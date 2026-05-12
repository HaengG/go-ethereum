package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"math"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/rpc"
)

// Pre-funded test account private keys (deterministic, matching genesis alloc)
var testPrivateKeys = []string{
	"7fcc8aa99a9eacbce3d2b4f8898856766a4b02f8a8868e4fd431ff8fed803bce",
	"c3b4f809f118e4be49d30f47bcfbea51ae01657ef8df56e9c6c70f0a54bd1e08",
	"87875c9412e02e179d32c9d0b20dd733856040880f19c8d0fa48f74350aeae54",
	"73ccc9eff68e805e36a6ba0bc92dd1e6cdf371901095c4ed64de77c359000973",
	"afd047a53d4eb88a3d00bbfa324c0e84255bcd1e321a6c907b077ea12bf07de8",
	"071239c94798cddbefc1e84ef9bd9bf1f6f38e7e667de9827c64788c20e016bb",
	"21208dea960bcb478ece70471ae1d46fea003c62e1ad02e921d89cf536926050",
	"28556ec66c571e68c48c1e74f9229c442bcdb7b839ee553ca0d35863bf94c4a7",
	"15222e0b627544e6e6c0554e494ec5c9e9496fb09cd13316f6eac4b5af5eb245",
	"2f9b93ff272f47f78be852e98f9b4f3c07efb746c49e61ef7e500a346fea8cbc",
}

const (
	defaultRPC      = "http://localhost:8545"
	defaultMode     = "ecdsa"
	defaultAccounts = 10
	defaultTxCount  = 1000
	defaultRate     = 100
	defaultDuration = 30
)

// LoadGenConfig holds the configuration for the load generator.
type LoadGenConfig struct {
	RPC          string
	Mode         string
	Accounts     int
	TxCount      int
	Rate         int  // TPS target
	Duration     int  // seconds
	ForceFullKey bool // if true, always use PubKeyMode=Full (avoids race with chain pubkey cache)
}

// Account represents a test account with its keys and nonce.
type Account struct {
	Address     common.Address
	ECDSAKey    *ecdsa.PrivateKey
	PQCSecKey   []byte
	Nonce       uint64
	FirstTxSent bool // tracks if first TX sent for PubKeyMode switching
	mu          sync.Mutex
}

// Stats accumulates overall metrics.
type Stats struct {
	TxSent         int64
	TxConfirmed    int64
	TotalLatency   int64 // nanoseconds
	MinLatency     time.Duration
	MaxLatency     time.Duration
	TotalBlockSize int64 // bytes
	BlocksObserved int64
	StartTime      time.Time
	EndTime        time.Time
}

func main() {
	var cfg LoadGenConfig
	var printAddrs bool
	flag.StringVar(&cfg.RPC, "rpc", defaultRPC, "RPC endpoint")
	flag.StringVar(&cfg.Mode, "mode", defaultMode, "TX mode: pqc, hybrid, ecdsa")
	flag.IntVar(&cfg.Accounts, "accounts", defaultAccounts, "Number of test accounts")
	flag.IntVar(&cfg.TxCount, "txcount", defaultTxCount, "Total transactions to send")
	flag.IntVar(&cfg.Rate, "rate", defaultRate, "Target TPS")
	flag.IntVar(&cfg.Duration, "duration", defaultDuration, "Duration in seconds")
	flag.BoolVar(&printAddrs, "print-addresses", false, "Print PQC pubkey-derived addresses (for genesis.alloc) and exit")
	flag.BoolVar(&cfg.ForceFullKey, "full-pubkey", true, "Always use PubKeyMode=Full (avoids race with chain pubkey cache; default true for PQC-only mode)")
	flag.Parse()

	if printAddrs {
		if err := printPQCAddresses(); err != nil {
			log.Fatalf("Failed to print PQC addresses: %v", err)
		}
		return
	}

	if err := validateConfig(&cfg); err != nil {
		log.Fatalf("Invalid config: %v", err)
	}

	client, err := rpc.Dial(cfg.RPC)
	if err != nil {
		log.Fatalf("Failed to connect to RPC: %v", err)
	}
	defer client.Close()

	// Check chain ID and get initial state
	var chainIDHex string
	if err := client.Call(&chainIDHex, "eth_chainId"); err != nil {
		log.Fatalf("Failed to get chain ID: %v", err)
	}
	chainID := new(big.Int)
	chainID.SetString(chainIDHex[2:], 16)
	fmt.Printf("Connected to chain ID %v\n", chainID)

	// Load pre-funded accounts (keys hardcoded, matching genesis alloc)
	accounts, err := loadPrefundedAccounts(cfg.Accounts, cfg.Mode)
	if err != nil {
		log.Fatalf("Failed to load accounts: %v", err)
	}

	// Fetch initial nonces
	for i := range accounts {
		nonce, err := getAccountNonce(client, accounts[i].Address)
		if err != nil {
			log.Fatalf("Failed to get nonce for account %v: %v", accounts[i].Address, err)
		}
		accounts[i].Nonce = nonce
		fmt.Printf("Account %d: %s (nonce=%d)\n", i, accounts[i].Address.Hex(), nonce)
	}

	stats := &Stats{
		StartTime:  time.Now(),
		MinLatency: time.Duration(math.MaxInt64),
	}

	// Launch TX sender and confirmation tracker
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Duration)*time.Second)
	defer cancel()

	txChan := make(chan *types.Transaction, cfg.TxCount+100)
	var wg sync.WaitGroup

	// Sender goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendTransactions(ctx, client, accounts, cfg, chainID, txChan, stats)
		close(txChan)
	}()

	// Confirmation tracker goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		trackConfirmations(ctx, client, txChan, stats)
	}()

	wg.Wait()
	stats.EndTime = time.Now()

	// Print results
	printResults(&cfg, stats)
}

// loadPrefundedAccounts loads pre-funded accounts from hardcoded private keys.
// These addresses must be pre-allocated in genesis_configured.json.
//
// For mode=="pqc": ML-DSA keys are derived deterministically from the ECDSA
// private key bytes (used as a 32-byte seed via pqc.DSAKeyGenFromSeed). The
// resulting account.Address is the PQC pubkey-derived address (must be in
// genesis alloc); ECDSA address is unused in PQC-only chain phase.
// For mode=="hybrid": ECDSA-derived address is used (HybridSigner.Sender returns
// the ECDSA address). PQC keys are still derived deterministically.
// For mode=="ecdsa": only ECDSA key/address is loaded.
func loadPrefundedAccounts(count int, mode string) ([]*Account, error) {
	if count > len(testPrivateKeys) {
		count = len(testPrivateKeys)
	}

	accounts := make([]*Account, count)

	for i := 0; i < count; i++ {
		acc := &Account{}

		// Load ECDSA key from hardcoded private key
		ecKey, err := crypto.HexToECDSA(testPrivateKeys[i])
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key %d: %w", i, err)
		}
		acc.ECDSAKey = ecKey
		acc.Address = crypto.PubkeyToAddress(ecKey.PublicKey) // default

		// Deterministically derive PQC key for pqc/hybrid modes
		if mode == "pqc" || mode == "hybrid" {
			seed, derr := hex.DecodeString(testPrivateKeys[i])
			if derr != nil || len(seed) < 32 {
				return nil, fmt.Errorf("failed to decode seed for account %d: %v", i, derr)
			}
			pubKey, secKey, err := pqc.DSAKeyGenFromSeed(pqc.ProfileStandard, seed)
			if err != nil {
				return nil, fmt.Errorf("failed to generate PQC key for account %d: %w", i, err)
			}
			acc.PQCSecKey = secKey

			if mode == "pqc" {
				// Use PQC pubkey-derived address; must be pre-funded in genesis alloc.
				acc.Address = pqc.PubkeyToAddress(pubKey)
			}
		}

		accounts[i] = acc
	}

	return accounts, nil
}

// printPQCAddresses computes deterministic PQC addresses for the test keys
// and prints a JSON snippet suitable for genesis.alloc. Triggered by
// -print-addresses flag.
func printPQCAddresses() error {
	fmt.Println("// PQC pubkey-derived addresses (deterministic from testPrivateKeys)")
	fmt.Println("// Insert these into genesis_configured.json \"alloc\" with desired balance.")
	fmt.Println("// Balance 0x21e19e0c9bab2400000 = 10000 ETH")
	for i, hexKey := range testPrivateKeys {
		seed, err := hex.DecodeString(hexKey)
		if err != nil {
			return err
		}
		pubKey, _, err := pqc.DSAKeyGenFromSeed(pqc.ProfileStandard, seed)
		if err != nil {
			return err
		}
		addr := pqc.PubkeyToAddress(pubKey)
		fmt.Printf("    \"%s\": { \"balance\": \"0x21e19e0c9bab2400000\" }, // pqc account %d\n",
			strings.ToLower(addr.Hex()[2:]), i)
	}
	return nil
}

func validateConfig(cfg *LoadGenConfig) error {
	if cfg.Accounts <= 0 {
		return fmt.Errorf("accounts must be > 0")
	}
	if cfg.TxCount <= 0 {
		return fmt.Errorf("txcount must be > 0")
	}
	if cfg.Rate <= 0 {
		return fmt.Errorf("rate must be > 0")
	}
	if cfg.Duration <= 0 {
		return fmt.Errorf("duration must be > 0")
	}
	if cfg.Mode != "pqc" && cfg.Mode != "hybrid" && cfg.Mode != "ecdsa" {
		return fmt.Errorf("mode must be pqc, hybrid, or ecdsa")
	}
	return nil
}


func getAccountNonce(client *rpc.Client, addr common.Address) (uint64, error) {
	var nonceHex string
	err := client.Call(&nonceHex, "eth_getTransactionCount", addr.Hex(), "pending")
	if err != nil {
		return 0, err
	}

	nonce := new(big.Int)
	nonce.SetString(nonceHex[2:], 16)
	return nonce.Uint64(), nil
}

func sendTransactions(ctx context.Context, client *rpc.Client, accounts []*Account, cfg LoadGenConfig, chainID *big.Int, txChan chan<- *types.Transaction, stats *Stats) {
	// Rate limiter
	ticker := time.NewTicker(time.Duration(float64(time.Second) / float64(cfg.Rate)))
	defer ticker.Stop()

	sentCount := 0
	accIdx := 0

	for i := 0; i < cfg.TxCount; i++ {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// Round-robin account selection
		accToUse := accIdx % cfg.Accounts
		accIdx++

		acc := accounts[accToUse]
		acc.mu.Lock()

		// Build transaction based on mode
		var tx *types.Transaction
		var err error

		switch cfg.Mode {
		case "pqc":
			tx, err = buildPQCTx(acc, cfg, chainID)
		case "hybrid":
			tx, err = buildHybridTx(acc, cfg, chainID)
		case "ecdsa":
			tx, err = buildECDSATx(acc, cfg, chainID)
		}

		if err != nil {
			acc.mu.Unlock()
			log.Printf("Failed to build TX %d: %v", sentCount, err)
			continue
		}

		// Increment nonce optimistically (pre-send)
		acc.Nonce++
		acc.mu.Unlock()

		// Send via eth_sendRawTransaction
		txData, err := tx.MarshalBinary()
		if err != nil {
			log.Printf("Failed to marshal TX %d: %v", sentCount, err)
			continue
		}

		var txHash string
		err = client.Call(&txHash, "eth_sendRawTransaction", "0x"+hex.EncodeToString(txData))

		if err != nil {
			log.Printf("Failed to send TX %d: %v", sentCount, err)
			continue
		}

		// Send to confirmation tracker
		txChan <- tx

		atomic.AddInt64(&stats.TxSent, 1)
		sentCount++
	}
}

func buildPQCTx(acc *Account, cfg LoadGenConfig, chainID *big.Int) (*types.Transaction, error) {
	if acc.PQCSecKey == nil {
		return nil, fmt.Errorf("no PQC secret key available")
	}

	cal := pqc.Default

	// Determine PubKeyMode. When -full-pubkey=true (default), always use Full mode
	// to avoid the race where the chain hasn't yet cached the sender's pubkey
	// when a Hash-mode TX arrives. This measures the worst-case TX size (4,431 B).
	// Set -full-pubkey=false to use the adaptive Full-then-Hash pattern after warmup.
	pubKeyMode := types.PubKeyModeFull
	var pubKeyField []byte

	if !cfg.ForceFullKey && acc.FirstTxSent {
		pubKeyMode = types.PubKeyModeHash
		// For hash mode, store Keccak256 of the public key
		pubKey, err := cal.DSAPublicFromSecret(pqc.TierStandard, acc.PQCSecKey)
		if err != nil {
			return nil, fmt.Errorf("failed to extract public key: %w", err)
		}
		pubKeyField = crypto.Keccak256(pubKey)
	}

	// Create a minimal PQCTx (value transfer to self)
	pqcTx := &types.PQCTx{
		ChainID:    new(big.Int).Set(chainID),
		Nonce:      acc.Nonce,
		GasTipCap:  big.NewInt(1_000_000_000),     // 1 Gwei
		GasFeeCap:  big.NewInt(2_000_000_000),     // 2 Gwei
		Gas:        21000,                          // standard transfer
		To:         &acc.Address,                   // send to self
		Value:      big.NewInt(0),
		Data:       []byte{},
		AccessList: types.AccessList{},
		DSAProfile: "PC-DSA-Standard",
		PubKeyMode: pubKeyMode,
		PublicKey:  pubKeyField,
		Signature:  nil,                   // will be set by signer
	}

	// Sign the transaction
	tx := types.NewTx(pqcTx)
	signer := types.MakePQCSigner(chainID)

	signedTx, err := types.SignPQCTx(tx, signer, acc.PQCSecKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign PQC transaction: %w", err)
	}

	// Mark first TX as sent for next use
	acc.FirstTxSent = true

	return signedTx, nil
}

func buildHybridTx(acc *Account, cfg LoadGenConfig, chainID *big.Int) (*types.Transaction, error) {
	if acc.ECDSAKey == nil || acc.PQCSecKey == nil {
		return nil, fmt.Errorf("missing ECDSA or PQC key for hybrid mode")
	}

	// Create a minimal HybridTx
	hybridTx := &types.HybridTx{
		ChainID:    new(big.Int).Set(chainID),
		Nonce:      acc.Nonce,
		GasTipCap:  big.NewInt(1_000_000_000),
		GasFeeCap:  big.NewInt(2_000_000_000),
		Gas:        21000,
		To:         &acc.Address,
		Value:      big.NewInt(0),
		Data:       []byte{},
		AccessList: types.AccessList{},
		DSAProfile: "PC-DSA-Standard",
		V:          nil,
		R:          nil,
		S:          nil,
		PublicKey:  nil,
		PQCSig:     nil,
	}

	// Sign the transaction with both ECDSA and ML-DSA
	tx := types.NewTx(hybridTx)
	signer := types.MakeHybridSigner(chainID)

	signedTx, err := types.SignHybridTx(tx, signer, crypto.FromECDSA(acc.ECDSAKey), acc.PQCSecKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign hybrid transaction: %w", err)
	}

	return signedTx, nil
}

func buildECDSATx(acc *Account, cfg LoadGenConfig, chainID *big.Int) (*types.Transaction, error) {
	if acc.ECDSAKey == nil {
		return nil, fmt.Errorf("no ECDSA key available")
	}

	// Create a standard EIP-1559 DynamicFeeTx (type 0x02)
	dynamicTx := &types.DynamicFeeTx{
		ChainID:    new(big.Int).Set(chainID),
		Nonce:      acc.Nonce,
		GasTipCap:  big.NewInt(1_000_000_000),     // 1 Gwei
		GasFeeCap:  big.NewInt(2_000_000_000),     // 2 Gwei
		Gas:        21000,                          // standard transfer
		To:         &acc.Address,                   // send to self
		Value:      big.NewInt(0),
		Data:       []byte{},
		AccessList: types.AccessList{},
	}

	// Sign the transaction with ECDSA
	tx := types.NewTx(dynamicTx)
	signer := types.NewLondonSigner(chainID)

	signedTx, err := types.SignTx(tx, signer, acc.ECDSAKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign ECDSA transaction: %w", err)
	}

	return signedTx, nil
}

func trackConfirmations(ctx context.Context, client *rpc.Client, txChan <-chan *types.Transaction, stats *Stats) {
	confirmationTimeout := 30 * time.Second
	pendingTxs := make(map[string]time.Time) // txHash -> sentTime
	var mu sync.Mutex

	// Goroutine to periodically check TX confirmations
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	checkConfirmations := func() {
		mu.Lock()
		defer mu.Unlock()

		for txHash, sentTime := range pendingTxs {
			if time.Since(sentTime) > confirmationTimeout {
				// TX timed out without confirmation
				delete(pendingTxs, txHash)
				continue
			}

			// Query TX receipt
			var receipt map[string]interface{}
			err := client.Call(&receipt, "eth_getTransactionReceipt", txHash)
			if err == nil && receipt != nil {
				// TX confirmed
				confirmLatency := time.Since(sentTime)
				atomic.AddInt64(&stats.TxConfirmed, 1)
				atomic.AddInt64(&stats.TotalLatency, int64(confirmLatency))

				if confirmLatency < stats.MinLatency {
					stats.MinLatency = confirmLatency
				}
				if confirmLatency > stats.MaxLatency {
					stats.MaxLatency = confirmLatency
				}

				delete(pendingTxs, txHash)
			}
		}
	}

	// Confirmation checking loop
	go func() {
		for {
			select {
			case <-ctx.Done():
				// Final confirmation check
				checkConfirmations()
				return
			case <-ticker.C:
				checkConfirmations()
			}
		}
	}()

	// Main loop to add new TXs to pending
	for tx := range txChan {
		txHash := tx.Hash()
		sentTime := time.Now()
		mu.Lock()
		pendingTxs[txHash.Hex()] = sentTime
		mu.Unlock()
	}

	// Wait a bit for final confirmations after sender finishes
	time.Sleep(5 * time.Second)
	checkConfirmations()
}

func printResults(cfg *LoadGenConfig, stats *Stats) {
	duration := stats.EndTime.Sub(stats.StartTime).Seconds()

	txSent := atomic.LoadInt64(&stats.TxSent)
	txConfirmed := atomic.LoadInt64(&stats.TxConfirmed)

	var avgLatency time.Duration
	if txConfirmed > 0 {
		totalLat := atomic.LoadInt64(&stats.TotalLatency)
		avgLatency = time.Duration(totalLat / txConfirmed)
	}

	var actualTPS float64
	if duration > 0 {
		actualTPS = float64(txConfirmed) / duration
	}

	fmt.Println("\n" + strings.Repeat("=", 70))
	fmt.Println("PQC Load Generator Results")
	fmt.Println(strings.Repeat("=", 70))
	fmt.Printf("Mode: %s | Accounts: %d | Duration: %.1fs\n", cfg.Mode, cfg.Accounts, duration)
	fmt.Printf("TX Sent: %d | TX Confirmed: %d | TPS: %.1f\n", txSent, txConfirmed, actualTPS)
	if txConfirmed > 0 {
		fmt.Printf("Avg Latency: %v | Min: %v | Max: %v\n", avgLatency, stats.MinLatency, stats.MaxLatency)
	}
	fmt.Println(strings.Repeat("=", 70))
}
