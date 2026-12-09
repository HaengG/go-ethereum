package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/rpc"
)

// Keep these keys and ML-DSA seed derivation identical to cmd/pqc-loadgen.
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

type account struct {
	address  common.Address
	ec       *ecdsa.PrivateKey
	pub, sec []byte
	nonce    uint64
}

func loadAccounts(c config) ([]*account, error) {
	accounts := make([]*account, c.accounts)
	for i := range accounts {
		ec, err := crypto.HexToECDSA(testPrivateKeys[i])
		if err != nil {
			return nil, err
		}
		a := &account{ec: ec, address: crypto.PubkeyToAddress(ec.PublicKey)}
		if c.mode != "ecdsa" {
			seed := crypto.FromECDSA(ec)
			if c.mode == "hybrid" {
				seed = crypto.Keccak256([]byte("hybrid-"), seed)
			}
			a.pub, a.sec, err = pqc.DSAKeyGenFromSeed(pqc.ProfileStandard, seed)
			if err != nil {
				return nil, err
			}
			if strings.HasPrefix(c.mode, "pqc-") {
				a.address = pqc.PubkeyToAddress(a.pub)
			}
		}
		accounts[i] = a
	}
	return accounts, nil
}

// Prepare payload and unsigned transaction outside the signing timer. The timer
// includes precisely the repository's hardened signing helper, including its
// public-key extraction and self-verification when applicable.
func signBatch(c config, a *account, chainID, price *big.Int, data []byte, full bool) (*types.Transaction, float64, error) {
	// A conservative limit also covers Prague's EIP-7623 calldata floor.
	gas := uint64(21000 + 40*len(data))
	var tx *types.Transaction
	switch c.mode {
	case "ecdsa":
		tx = types.NewTx(&types.DynamicFeeTx{ChainID: chainID, Nonce: a.nonce, GasTipCap: price, GasFeeCap: price, Gas: gas, To: &a.address, Value: new(big.Int), Data: data})
	case "hybrid":
		tx = types.NewTx(&types.HybridTx{ChainID: chainID, Nonce: a.nonce, GasTipCap: price, GasFeeCap: price, Gas: gas, To: &a.address, Value: new(big.Int), Data: data, DSAProfile: pqc.ProfileStandard})
	default:
		mode := types.PubKeyModeFull
		var key []byte
		if c.mode == "pqc-hash" && !full {
			mode, key = types.PubKeyModeHash, crypto.Keccak256(a.pub)
		}
		tx = types.NewTx(&types.PQCTx{ChainID: chainID, Nonce: a.nonce, GasTipCap: price, GasFeeCap: price, Gas: gas, To: &a.address, Value: new(big.Int), Data: data, DSAProfile: pqc.ProfileStandard, PubKeyMode: mode, PublicKey: key})
	}
	ecSigner, hybridSigner, pqcSigner := types.NewLondonSigner(chainID), types.MakeHybridSigner(chainID), types.MakePQCSigner(chainID)
	ecBytes := crypto.FromECDSA(a.ec)
	start := time.Now()
	var err error
	switch c.mode {
	case "ecdsa":
		tx, err = types.SignTx(tx, ecSigner, a.ec)
	case "hybrid":
		tx, err = types.SignHybridTx(tx, hybridSigner, ecBytes, a.sec)
	default:
		tx, err = types.SignPQCTx(tx, pqcSigner, a.sec)
	}
	return tx, float64(time.Since(start)) / float64(time.Microsecond), err
}

func pendingNonce(ctx context.Context, client *rpc.Client, addr common.Address) (uint64, error) {
	var nonce hexutil.Uint64
	err := client.CallContext(ctx, &nonce, "eth_getTransactionCount", addr, "pending")
	return uint64(nonce), err
}

type receipt struct {
	Status      *hexutil.Uint64 `json:"status"`
	BlockNumber *hexutil.Big    `json:"blockNumber"`
}

func receiptSuccess(r *receipt) bool {
	return r != nil && r.BlockNumber != nil && r.Status != nil && uint64(*r.Status) == types.ReceiptStatusSuccessful
}

func submit(ctx context.Context, client *rpc.Client, tx *types.Transaction, wire []byte) error {
	var hash common.Hash
	if err := client.CallContext(ctx, &hash, "eth_sendRawTransaction", hexutil.Bytes(wire)); err != nil {
		return err
	}
	if hash != tx.Hash() {
		return errors.New("RPC returned a transaction hash different from the signed transaction")
	}
	return nil
}

func register(ctx context.Context, client *rpc.Client, c config, a *account, chainID, price *big.Int) error {
	tx, _, err := signBatch(c, a, chainID, price, nil, true)
	if err != nil {
		return err
	}
	wire, err := tx.MarshalBinary()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.receiptTimeout*float64(time.Second)))
	defer cancel()
	if err := submit(ctx, client, tx, wire); err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var r *receipt
		if err := client.CallContext(ctx, &r, "eth_getTransactionReceipt", tx.Hash()); err != nil {
			return err
		}
		if r != nil {
			if !receiptSuccess(r) {
				return errors.New("full-key registration receipt is not successful and mined")
			}
			a.nonce, err = pendingNonce(ctx, client, a.address)
			if err != nil {
				return err
			}
			if a.nonce <= tx.Nonce() {
				return errors.New("pending nonce did not advance after registration")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type pendingTx struct {
	hash common.Hash
	sent time.Time
}
type receiptStats struct {
	latencies                   []float64
	failed, timedOut, rpcErrors int
}

// A single tracker batches receipt queries rather than launching one goroutine
// and polling loop for every transaction. RPC queries are bounded and retried;
// missing receipts expire individually at receipt-timeout.
func trackReceipts(ctx context.Context, client *rpc.Client, incoming <-chan pendingTx, timeout time.Duration) receiptStats {
	var stats receiptStats
	pending := make(map[common.Hash]time.Time)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	check := func() {
		now := time.Now()
		var hashes []common.Hash
		for hash, sent := range pending {
			if now.Sub(sent) >= timeout {
				stats.timedOut++
				delete(pending, hash)
			} else {
				hashes = append(hashes, hash)
			}
		}
		for offset := 0; offset < len(hashes); offset += 100 {
			chunk := hashes[offset:min(offset+100, len(hashes))]
			results := make([]*receipt, len(chunk))
			calls := make([]rpc.BatchElem, len(chunk))
			for i, hash := range chunk {
				calls[i] = rpc.BatchElem{Method: "eth_getTransactionReceipt", Args: []interface{}{hash}, Result: &results[i]}
			}
			queryCtx, cancel := context.WithTimeout(ctx, min(timeout, 2*time.Second))
			err := client.BatchCallContext(queryCtx, calls)
			cancel()
			if err != nil {
				stats.rpcErrors++
				continue
			}
			for i, r := range results {
				if calls[i].Error != nil {
					stats.rpcErrors++
					continue
				}
				if r == nil {
					continue
				}
				if receiptSuccess(r) {
					stats.latencies = append(stats.latencies, float64(time.Since(pending[chunk[i]]))/float64(time.Millisecond))
				} else {
					stats.failed++
				}
				delete(pending, chunk[i])
			}
		}
	}
	for incoming != nil || len(pending) != 0 {
		select {
		case p, ok := <-incoming:
			if !ok {
				incoming = nil
				check()
			} else {
				pending[p.hash] = p.sent
			}
		case <-ticker.C:
			check()
		case <-ctx.Done():
			stats.timedOut += len(pending)
			return stats
		}
	}
	return stats
}

func runGateway(ctx context.Context, c config, out io.Writer) error {
	setupCtx, cancelSetup := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSetup()
	client, err := rpc.DialContext(setupCtx, c.rpcURL)
	if err != nil {
		return err
	}
	defer client.Close()
	var chainHex, priceHex hexutil.Big
	if err := client.CallContext(setupCtx, &chainHex, "eth_chainId"); err != nil {
		return err
	}
	if err := client.CallContext(setupCtx, &priceHex, "eth_gasPrice"); err != nil {
		return err
	}
	chainID, price := (*big.Int)(&chainHex), (*big.Int)(&priceHex)
	if chainID.Sign() <= 0 || price.Sign() < 0 {
		return errors.New("invalid RPC chain ID or gas price")
	}
	accounts, err := loadAccounts(c)
	if err != nil {
		return err
	}
	for _, a := range accounts {
		a.nonce, err = pendingNonce(setupCtx, client, a.address)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "account=%s pending_nonce=%d\n", a.address, a.nonce)
	}
	cancelSetup()
	if c.mode == "pqc-hash" {
		for _, a := range accounts {
			if err := register(ctx, client, c, a, chainID, price); err != nil {
				return fmt.Errorf("register %s: %w", a.address, err)
			}
		}
	}
	incoming := make(chan pendingTx, 1024)
	done := make(chan receiptStats, 1)
	go func() {
		done <- trackReceipts(ctx, client, incoming, time.Duration(c.receiptTimeout*float64(time.Second)))
	}()
	startHW := readHardware()
	start := time.Now()
	window := time.Duration(c.duration * float64(time.Second))
	measureCtx, cancelMeasure := context.WithDeadline(ctx, start.Add(window))
	defer cancelMeasure()
	interval := time.Duration(float64(time.Second) * float64(c.batch) / c.eventRate)
	var signs, lengths []float64
	attempted, rejected := 0, 0
	var sendErr error
	// A complete batch becomes available after b/event-rate seconds. Never send
	// a partial batch or a batch after the measurement deadline.
sendLoop:
	for index := 0; ; index++ {
		due := start.Add(time.Duration(float64(index+1) * float64(interval)))
		if !due.Before(start.Add(window)) {
			due = start.Add(window)
		}
		timer := time.NewTimer(max(0, time.Until(due)))
		select {
		case <-measureCtx.Done():
			timer.Stop()
			break sendLoop
		case <-timer.C:
		}
		if !time.Now().Before(start.Add(window)) {
			break
		}
		a := accounts[index%len(accounts)]
		data := make([]byte, c.batch*c.eventSize)
		// Deterministic, varying nonzero/zero payload bytes with exact event size.
		for i := range data {
			data[i] = byte(index*c.batch + i + 1)
		}
		tx, signUS, err := signBatch(c, a, chainID, price, data, false)
		if err != nil {
			sendErr = err
			break
		}
		wire, err := tx.MarshalBinary()
		if err != nil {
			sendErr = err
			break
		}
		if measureCtx.Err() != nil {
			break
		}
		attempted++
		signs = append(signs, signUS/1000)
		lengths = append(lengths, float64(len(wire)))
		sent := time.Now() // before the RPC round trip, not after its response
		err = submit(measureCtx, client, tx, wire)
		if err != nil {
			// A transport failure has an ambiguous acceptance outcome. Track the
			// locally known hash and stop sending to avoid reusing its nonce.
			var rpcErr rpc.Error
			if !errors.As(err, &rpcErr) {
				select {
				case incoming <- pendingTx{tx.Hash(), sent}:
				case <-ctx.Done():
				}
				if measureCtx.Err() == nil {
					sendErr = err
				}
				break
			}
			rejected++
			fmt.Fprintf(os.Stderr, "submission rejected: %v\n", err)
			// Refresh instead of incrementing on rejection, avoiding nonce gaps.
			a.nonce, err = pendingNonce(measureCtx, client, a.address)
			if err != nil {
				if measureCtx.Err() == nil {
					sendErr = err
				}
				break
			}
			continue
		}
		a.nonce++
		select {
		case incoming <- pendingTx{tx.Hash(), sent}:
		case <-ctx.Done():
			break sendLoop
		}
	}
	endHW := readHardware()
	measuredSeconds := time.Since(start).Seconds()
	cancelMeasure()
	close(incoming)
	receipts := <-done
	systemCPU, processCPU := cpuUsage(startHW, endHW)
	sorted(signs)
	sorted(receipts.latencies)
	committed := len(receipts.latencies) * c.batch
	submitted := attempted * c.batch
	completion := 0.0
	if submitted > 0 {
		completion = 100 * float64(committed) / float64(submitted)
	}
	notes := c.notes
	if receipts.timedOut > 0 || receipts.rpcErrors > 0 {
		notes += fmt.Sprintf("; timed_out_txs=%d receipt_rpc_errors=%d", receipts.timedOut, receipts.rpcErrors)
	}
	if sendErr != nil {
		notes += "; aborted=" + sendErr.Error()
	}
	row := []string{c.runID, runtime.GOARCH, c.mode, integer(c.batch), integer(c.eventSize), number(c.eventRate), number(measuredSeconds), integer(submitted), integer(committed), integer(rejected + receipts.failed), number(completion), number(float64(committed) / measuredSeconds), number(mean(signs)), number(percentile(signs, .95)), number(percentile(receipts.latencies, .5)), number(percentile(receipts.latencies, .95)), number(percentile(receipts.latencies, .99)), number(mean(lengths)), number(mean(lengths) / float64(c.batch)), number(systemCPU), number(processCPU), number(endHW.rssMB), number(endHW.tempC), notes}
	if err := appendCSV(c.csvPath, gatewayColumns, row, out); err != nil {
		return err
	}
	if sendErr != nil {
		return sendErr
	}
	return ctx.Err()
}
