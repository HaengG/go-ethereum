package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/csv"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"sort"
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

var iotjCSVColumns = []string{
	"run_id",
	"workload_id",
	"mode",
	"batch_size",
	"gateway_count",
	"event_size",
	"target_events_per_sec",
	"submitted_events",
	"submitted_txs",
	"committed_events",
	"committed_txs",
	"rejected_events",
	"avg_latency_ms",
	"p50_latency_ms",
	"p95_latency_ms",
	"p99_latency_ms",
	"duration_sec",
	"peak_pending_txs",
	"avg_txs_per_block",
	"avg_gas_per_block",
	"blocks_produced",
	"empty_blocks",
	"validator_failure_scenario",
	"recovery_time_sec",
	"max_no_block_interval_sec",
	"notes",
}

// LoadGenConfig holds the configuration for the load generator.
type LoadGenConfig struct {
	RPC            string
	Mode           string
	Accounts       int
	TxCount        int
	Rate           int  // TPS target
	Duration       int  // seconds
	ForceFullKey   bool // if true, always use PubKeyMode=Full (avoids race with chain pubkey cache)
	EventSize      int
	BatchSize      int
	EventRate      int
	GatewayCount   int
	ReceiptTimeout int
	Workload       string
	RunID          string
	CSVOut         string
	Notes          string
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
	latencyMu      sync.Mutex
	Latencies      []time.Duration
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
	flag.IntVar(&cfg.EventSize, "event-size", 0, "IoT event payload size in bytes; 0 keeps empty transfer payloads")
	flag.IntVar(&cfg.BatchSize, "batch-size", 1, "IoT events encoded per transaction")
	flag.IntVar(&cfg.EventRate, "event-rate", 0, "Target IoT events per second; when set, derives tx rate from event-rate / batch-size")
	flag.IntVar(&cfg.GatewayCount, "gateway-count", 1, "Logical gateway count for CSV reporting and payload variation")
	flag.IntVar(&cfg.ReceiptTimeout, "receipt-timeout", 120, "Seconds to keep waiting for confirmations after sending completes")
	flag.StringVar(&cfg.Workload, "workload", "raw", "Workload label for CSV output")
	flag.StringVar(&cfg.RunID, "run-id", "", "Run identifier for CSV output")
	flag.StringVar(&cfg.CSVOut, "csv-out", "", "Append IoT-J-compatible CSV summary to this path")
	flag.StringVar(&cfg.Notes, "notes", "", "Free-form notes for CSV output")
	flag.Parse()

	txCountSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "txcount" {
			txCountSet = true
		}
	})

	if cfg.BatchSize <= 0 {
		log.Fatalf("Invalid config: batch-size must be > 0")
	}
	if cfg.EventRate > 0 {
		cfg.Rate = int(math.Ceil(float64(cfg.EventRate) / float64(cfg.BatchSize)))
		if !txCountSet {
			cfg.TxCount = int(math.Ceil(float64(cfg.EventRate*cfg.Duration) / float64(cfg.BatchSize)))
		}
	}
	if cfg.RunID == "" {
		cfg.RunID = fmt.Sprintf("%s-%s-b%d-%s", cfg.Workload, cfg.Mode, cfg.BatchSize, time.Now().UTC().Format("20060102T150405Z"))
	}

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
		trackConfirmations(ctx, client, txChan, stats, time.Duration(cfg.ReceiptTimeout)*time.Second)
	}()

	wg.Wait()
	stats.EndTime = time.Now()

	// Print results
	printResults(&cfg, stats)
	if cfg.CSVOut != "" {
		if err := writeIoTJCSV(&cfg, stats); err != nil {
			log.Fatalf("Failed to write CSV: %v", err)
		}
	}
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
	if cfg.BatchSize <= 0 {
		return fmt.Errorf("batch-size must be > 0")
	}
	if cfg.EventSize < 0 {
		return fmt.Errorf("event-size must be >= 0")
	}
	if cfg.EventRate < 0 {
		return fmt.Errorf("event-rate must be >= 0")
	}
	if cfg.GatewayCount <= 0 {
		return fmt.Errorf("gateway-count must be > 0")
	}
	if cfg.ReceiptTimeout <= 0 {
		return fmt.Errorf("receipt-timeout must be > 0")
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
			tx, err = buildPQCTx(acc, cfg, chainID, sentCount)
		case "hybrid":
			tx, err = buildHybridTx(acc, cfg, chainID, sentCount)
		case "ecdsa":
			tx, err = buildECDSATx(acc, cfg, chainID, sentCount)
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

func makeIoTPayload(cfg LoadGenConfig, txIndex int) []byte {
	if cfg.EventSize <= 0 {
		return nil
	}
	payload := make([]byte, cfg.EventSize*cfg.BatchSize)
	for eventIdx := 0; eventIdx < cfg.BatchSize; eventIdx++ {
		offset := eventIdx * cfg.EventSize
		end := offset + cfg.EventSize
		eventNumber := txIndex*cfg.BatchSize + eventIdx
		gatewayIndex := eventNumber % cfg.GatewayCount
		for i := offset; i < end; i++ {
			payload[i] = byte((eventNumber + gatewayIndex + i) & 0xff)
		}
		if cfg.EventSize >= 66 {
			copy(payload[offset:offset+16], crypto.Keccak256([]byte(fmt.Sprintf("%s:%d:%d", cfg.RunID, eventNumber, gatewayIndex)))[:16])
			big.NewInt(time.Now().Unix()).FillBytes(payload[offset+16 : offset+24])
			payload[offset+24] = byte(eventNumber >> 8)
			payload[offset+25] = byte(eventNumber)
			copy(payload[offset+26:offset+58], crypto.Keccak256([]byte(fmt.Sprintf("value:%s:%d", cfg.RunID, eventNumber))))
			big.NewInt(int64(eventNumber)).FillBytes(payload[offset+58 : offset+66])
		}
	}
	return payload
}

func estimateGasLimit(data []byte) uint64 {
	gas := uint64(21000)
	for _, b := range data {
		if b == 0 {
			gas += 4
		} else {
			gas += 16
		}
	}
	return gas + 10000
}

func buildPQCTx(acc *Account, cfg LoadGenConfig, chainID *big.Int, txIndex int) (*types.Transaction, error) {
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
	data := makeIoTPayload(cfg, txIndex)
	gasLimit := estimateGasLimit(data)

	// Create a minimal PQCTx (value transfer to self)
	pqcTx := &types.PQCTx{
		ChainID:    new(big.Int).Set(chainID),
		Nonce:      acc.Nonce,
		GasTipCap:  big.NewInt(1_000_000_000), // 1 Gwei
		GasFeeCap:  big.NewInt(2_000_000_000), // 2 Gwei
		Gas:        gasLimit,
		To:         &acc.Address, // send to self
		Value:      big.NewInt(0),
		Data:       data,
		AccessList: types.AccessList{},
		DSAProfile: "PC-DSA-Standard",
		PubKeyMode: pubKeyMode,
		PublicKey:  pubKeyField,
		Signature:  nil, // will be set by signer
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

func buildHybridTx(acc *Account, cfg LoadGenConfig, chainID *big.Int, txIndex int) (*types.Transaction, error) {
	if acc.ECDSAKey == nil || acc.PQCSecKey == nil {
		return nil, fmt.Errorf("missing ECDSA or PQC key for hybrid mode")
	}
	data := makeIoTPayload(cfg, txIndex)
	gasLimit := estimateGasLimit(data)

	// Create a minimal HybridTx
	hybridTx := &types.HybridTx{
		ChainID:    new(big.Int).Set(chainID),
		Nonce:      acc.Nonce,
		GasTipCap:  big.NewInt(1_000_000_000),
		GasFeeCap:  big.NewInt(2_000_000_000),
		Gas:        gasLimit,
		To:         &acc.Address,
		Value:      big.NewInt(0),
		Data:       data,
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

func buildECDSATx(acc *Account, cfg LoadGenConfig, chainID *big.Int, txIndex int) (*types.Transaction, error) {
	if acc.ECDSAKey == nil {
		return nil, fmt.Errorf("no ECDSA key available")
	}
	data := makeIoTPayload(cfg, txIndex)
	gasLimit := estimateGasLimit(data)

	// Create a standard EIP-1559 DynamicFeeTx (type 0x02)
	dynamicTx := &types.DynamicFeeTx{
		ChainID:    new(big.Int).Set(chainID),
		Nonce:      acc.Nonce,
		GasTipCap:  big.NewInt(1_000_000_000), // 1 Gwei
		GasFeeCap:  big.NewInt(2_000_000_000), // 2 Gwei
		Gas:        gasLimit,
		To:         &acc.Address, // send to self
		Value:      big.NewInt(0),
		Data:       data,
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

func trackConfirmations(ctx context.Context, client *rpc.Client, txChan <-chan *types.Transaction, stats *Stats, confirmationTimeout time.Duration) {
	pendingTxs := make(map[string]time.Time) // txHash -> sentTime
	var mu sync.Mutex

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

				stats.latencyMu.Lock()
				stats.Latencies = append(stats.Latencies, confirmLatency)
				if confirmLatency < stats.MinLatency {
					stats.MinLatency = confirmLatency
				}
				if confirmLatency > stats.MaxLatency {
					stats.MaxLatency = confirmLatency
				}
				stats.latencyMu.Unlock()

				delete(pendingTxs, txHash)
			}
		}
	}

	for {
		select {
		case tx, ok := <-txChan:
			if !ok {
				deadline := time.Now().Add(confirmationTimeout)
				for time.Now().Before(deadline) {
					checkConfirmations()
					mu.Lock()
					pendingCount := len(pendingTxs)
					mu.Unlock()
					if pendingCount == 0 {
						return
					}
					time.Sleep(2 * time.Second)
				}
				checkConfirmations()
				return
			}
			txHash := tx.Hash()
			sentTime := time.Now()
			mu.Lock()
			pendingTxs[txHash.Hex()] = sentTime
			mu.Unlock()
		case <-ticker.C:
			checkConfirmations()
		case <-ctx.Done():
			checkConfirmations()
			time.Sleep(500 * time.Millisecond)
		}
	}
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
	if cfg.EventSize > 0 || cfg.BatchSize > 1 || cfg.EventRate > 0 {
		fmt.Printf("IoT Events Submitted: %d | Events Confirmed: %d | Event/s: %.1f\n",
			txSent*int64(cfg.BatchSize), txConfirmed*int64(cfg.BatchSize), actualTPS*float64(cfg.BatchSize))
		fmt.Printf("Event Size: %d B | Batch Size: %d | Gateways: %d\n", cfg.EventSize, cfg.BatchSize, cfg.GatewayCount)
	}
	if txConfirmed > 0 {
		p50 := latencyPercentile(stats, 50)
		p95 := latencyPercentile(stats, 95)
		p99 := latencyPercentile(stats, 99)
		fmt.Printf("Avg Latency: %v | Min: %v | Max: %v | p50: %v | p95: %v | p99: %v\n",
			avgLatency, stats.MinLatency, stats.MaxLatency, p50, p95, p99)
	}
	fmt.Println(strings.Repeat("=", 70))
}

func latencyPercentile(stats *Stats, p float64) time.Duration {
	stats.latencyMu.Lock()
	values := append([]time.Duration(nil), stats.Latencies...)
	stats.latencyMu.Unlock()
	if len(values) == 0 {
		return 0
	}
	sort.Slice(values, func(i, j int) bool {
		return values[i] < values[j]
	})
	idx := int(math.Ceil((p/100.0)*float64(len(values)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return values[idx]
}

func durationMillis(d time.Duration) string {
	return fmt.Sprintf("%.2f", float64(d)/float64(time.Millisecond))
}

func appendCSV(path string, columns []string, row map[string]string) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	exists := false
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		exists = true
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()
	if !exists {
		if err := w.Write(columns); err != nil {
			return err
		}
	}
	values := make([]string, len(columns))
	for i, column := range columns {
		values[i] = row[column]
	}
	return w.Write(values)
}

func writeIoTJCSV(cfg *LoadGenConfig, stats *Stats) error {
	duration := stats.EndTime.Sub(stats.StartTime).Seconds()
	txSent := atomic.LoadInt64(&stats.TxSent)
	txConfirmed := atomic.LoadInt64(&stats.TxConfirmed)
	rejectedTxs := txSent - txConfirmed
	if rejectedTxs < 0 {
		rejectedTxs = 0
	}

	avgLatency := time.Duration(0)
	if txConfirmed > 0 {
		totalLat := atomic.LoadInt64(&stats.TotalLatency)
		avgLatency = time.Duration(totalLat / txConfirmed)
	}

	targetEventsPerSec := cfg.Rate * cfg.BatchSize
	if cfg.EventRate > 0 {
		targetEventsPerSec = cfg.EventRate
	}

	row := map[string]string{
		"run_id":                     cfg.RunID,
		"workload_id":                cfg.Workload,
		"mode":                       strings.ToUpper(cfg.Mode),
		"batch_size":                 fmt.Sprintf("%d", cfg.BatchSize),
		"gateway_count":              fmt.Sprintf("%d", cfg.GatewayCount),
		"event_size":                 fmt.Sprintf("%d", cfg.EventSize),
		"target_events_per_sec":      fmt.Sprintf("%d", targetEventsPerSec),
		"submitted_events":           fmt.Sprintf("%d", txSent*int64(cfg.BatchSize)),
		"submitted_txs":              fmt.Sprintf("%d", txSent),
		"committed_events":           fmt.Sprintf("%d", txConfirmed*int64(cfg.BatchSize)),
		"committed_txs":              fmt.Sprintf("%d", txConfirmed),
		"rejected_events":            fmt.Sprintf("%d", rejectedTxs*int64(cfg.BatchSize)),
		"avg_latency_ms":             durationMillis(avgLatency),
		"p50_latency_ms":             durationMillis(latencyPercentile(stats, 50)),
		"p95_latency_ms":             durationMillis(latencyPercentile(stats, 95)),
		"p99_latency_ms":             durationMillis(latencyPercentile(stats, 99)),
		"duration_sec":               fmt.Sprintf("%.2f", duration),
		"peak_pending_txs":           "",
		"avg_txs_per_block":          "",
		"avg_gas_per_block":          "",
		"blocks_produced":            "",
		"empty_blocks":               "",
		"validator_failure_scenario": "",
		"recovery_time_sec":          "",
		"max_no_block_interval_sec":  "",
		"notes":                      cfg.Notes,
	}

	return appendCSV(cfg.CSVOut, iotjCSVColumns, row)
}
