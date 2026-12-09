package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"os"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/rpc"
)

// Public, pre-funded testnet keys; identical to pqc-loadgen and pq-rpi-gateway.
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
	pub, sec []byte
	nonce    uint64
}

func loadAccounts() ([]*account, error) {
	as := make([]*account, len(testPrivateKeys))
	for i, key := range testPrivateKeys {
		ec, err := crypto.HexToECDSA(key)
		if err != nil {
			return nil, err
		}
		pub, sec, err := pqc.DSAKeyGenFromSeed(pqc.ProfileStandard, crypto.FromECDSA(ec))
		if err != nil {
			return nil, err
		}
		as[i] = &account{address: pqc.PubkeyToAddress(pub), pub: pub, sec: sec}
	}
	return as, nil
}

func signPQC(a *account, chain, price *big.Int, data []byte, hashMode bool) (*types.Transaction, error) {
	mode, key := uint8(types.PubKeyModeFull), a.pub
	if hashMode {
		mode, key = types.PubKeyModeHash, crypto.Keccak256(a.pub)
	}
	tx := types.NewTx(&types.PQCTx{ChainID: chain, Nonce: a.nonce, GasTipCap: price, GasFeeCap: price, Gas: uint64(21000 + 40*len(data)), To: &a.address, Value: new(big.Int), Data: data, DSAProfile: pqc.ProfileStandard, PubKeyMode: mode, PublicKey: key})
	return types.SignPQCTx(tx, types.MakePQCSigner(chain), a.sec)
}

type eventBatch struct{ arrivals []time.Duration }

// Poisson is an event-level process; batching preserves all 50 arrival times.
// Uniform and bursty end with a complete batch exactly at the 20s boundary.
func arrivalBatches(pattern string, rate int, window time.Duration, seed int64) []eventBatch {
	rng := rand.New(rand.NewSource(seed))
	var batches []eventBatch
	var current []time.Duration
	for i, seconds := 1, 0.0; ; i++ {
		switch pattern {
		case "uniform":
			seconds = float64(i) / float64(rate)
		case "poisson":
			seconds += rng.ExpFloat64() / float64(rate)
		case "bursty":
			cycleEvents := rate * 4
			seconds = float64((i-1)/cycleEvents)*4 + 2 + float64((i-1)%cycleEvents+1)/float64(2*rate)
		}
		at := time.Duration(seconds * float64(time.Second))
		if at > window {
			break
		}
		current = append(current, at)
		if len(current) == 50 {
			batches = append(batches, eventBatch{current})
			current = nil
		}
	}
	return batches
}

type pendingTx struct {
	hash     common.Hash
	arrivals []time.Duration
}
type receipt struct {
	Status      *hexutil.Uint64 `json:"status"`
	BlockNumber *hexutil.Big    `json:"blockNumber"`
}
type receiptStats struct {
	latencies                                 []float64
	failed, timedOut, rpcErrors, windowEvents int
	last                                      time.Duration
}

func trackReceipts(ctx context.Context, client *rpc.Client, incoming <-chan pendingTx, start time.Time, window, timeout time.Duration) receiptStats {
	var s receiptStats
	pending := make(map[common.Hash]pendingTx)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	check := func() {
		var hashes []common.Hash
		for h, p := range pending {
			if time.Since(start) > p.arrivals[49]+timeout {
				s.timedOut++
				delete(pending, h)
			} else {
				hashes = append(hashes, h)
			}
		}
		for offset := 0; offset < len(hashes); offset += 100 {
			chunk := hashes[offset:min(offset+100, len(hashes))]
			rs := make([]*receipt, len(chunk))
			calls := make([]rpc.BatchElem, len(chunk))
			for i, h := range chunk {
				calls[i] = rpc.BatchElem{Method: "eth_getTransactionReceipt", Args: []interface{}{h}, Result: &rs[i]}
			}
			q, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := client.BatchCallContext(q, calls)
			cancel()
			if err != nil {
				s.rpcErrors++
				continue
			}
			observed := time.Since(start)
			for i, r := range rs {
				if calls[i].Error != nil {
					s.rpcErrors++
					continue
				}
				if r == nil {
					continue
				}
				if r.BlockNumber == nil || r.Status == nil {
					s.rpcErrors++
					continue
				}
				if uint64(*r.Status) == types.ReceiptStatusSuccessful {
					for _, at := range pending[chunk[i]].arrivals {
						s.latencies = append(s.latencies, float64(observed-at)/float64(time.Millisecond))
					}
					s.last = max(s.last, observed)
					if observed <= window {
						s.windowEvents += 50
					}
				} else {
					s.failed++
				}
				delete(pending, chunk[i])
			}
		}
	}
	for incoming != nil || len(pending) > 0 {
		select {
		case p, ok := <-incoming:
			if !ok {
				incoming = nil
				check()
			} else {
				pending[p.hash] = p
			}
		case <-ticker.C:
			check()
		case <-ctx.Done():
			s.timedOut += len(pending)
			return s
		}
	}
	return s
}

func nonce(ctx context.Context, client *rpc.Client, a *account) error {
	q, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var n hexutil.Uint64
	if err := client.CallContext(q, &n, "eth_getTransactionCount", a.address, "pending"); err != nil {
		return err
	}
	a.nonce = uint64(n)
	return nil
}

func workload(ctx context.Context, client *rpc.Client, as []*account, chain, price *big.Int, pattern string, rate, iteration int) ([]float64, error) {
	const window = 20 * time.Second
	for _, a := range as {
		if err := nonce(ctx, client, a); err != nil {
			return nil, err
		}
	}
	seed := int64(7000 + iteration)
	batches := arrivalBatches(pattern, rate, window, seed)
	start := time.Now()
	incoming := make(chan pendingTx, len(batches))
	done := make(chan receiptStats, 1)
	go func() { done <- trackReceipts(ctx, client, incoming, start, window, 60*time.Second) }()
	type workerStats struct {
		submitted, rejected, unsent int
		lag                         float64
		err                         error
	}
	stats := make([]workerStats, len(as))
	var wg sync.WaitGroup
	for k, a := range as {
		wg.Add(1)
		go func(k int, a *account) {
			defer wg.Done()
			s := &stats[k]
			for j := k; j < len(batches); j += len(as) {
				batch := batches[j]
				due := start.Add(batch.arrivals[49])
				if err := pause(ctx, time.Until(due)); err != nil {
					s.err = err
					return
				}
				// Allow scheduling jitter at the final boundary, but no backlog drain of unsent work.
				if time.Since(start) > window+100*time.Millisecond {
					s.unsent++
					continue
				}
				data := make([]byte, 50*128)
				for i := range data {
					data[i] = byte(i + j + iteration)
				}
				tx, err := signPQC(a, chain, price, data, false)
				if err != nil {
					s.err = err
					return
				}
				wire, err := tx.MarshalBinary()
				if err != nil {
					s.err = err
					return
				}
				s.lag = max(s.lag, float64(time.Since(due))/float64(time.Millisecond))
				s.submitted += 50
				q, cancel := context.WithTimeout(ctx, 5*time.Second)
				var hash common.Hash
				err = client.CallContext(q, &hash, "eth_sendRawTransaction", hexutil.Bytes(wire))
				cancel()
				if err != nil {
					var rpcErr rpc.Error
					if !errors.As(err, &rpcErr) {
						incoming <- pendingTx{tx.Hash(), batch.arrivals}
						s.err = fmt.Errorf("ambiguous submission: %w", err)
						return
					}
					s.rejected++
					fmt.Fprintf(os.Stderr, "7A rejected: %v\n", err)
					if err := nonce(ctx, client, a); err != nil {
						s.err = err
						return
					}
					continue
				}
				if hash != tx.Hash() {
					s.err = errors.New("RPC transaction hash mismatch")
					return
				}
				a.nonce++
				incoming <- pendingTx{hash, batch.arrivals}
			}
		}(k, a)
	}
	wg.Wait()
	if err := pause(ctx, time.Until(start.Add(window))); err != nil {
		close(incoming)
		<-done
		return nil, err
	}
	close(incoming)
	rs := <-done
	var submitted, rejected, unsent int
	var lag float64
	for _, s := range stats {
		if s.err != nil {
			return nil, s.err
		}
		submitted += s.submitted
		rejected += s.rejected
		unsent += s.unsent
		lag = max(lag, s.lag)
	}
	committed := len(rs.latencies)
	completion := 0.0
	if submitted > 0 {
		completion = 100 * float64(committed) / float64(submitted)
	}
	p50, p95, p99 := quantiles(rs.latencies)
	elapsed := max(window, rs.last).Seconds()
	return []float64{float64(submitted), float64(committed), float64(rejected + rs.failed), completion, float64(committed) / elapsed, p50, p95, p99, float64(len(batches) * 50), float64(unsent * 50), float64(rs.timedOut), float64(rs.rpcErrors), lag, float64(rs.windowEvents) / 20, elapsed, float64(seed)}, ctx.Err()
}

func run7A(ctx context.Context, c config, summary io.Writer) error {
	client, err := rpc.DialContext(ctx, c.rpcURL)
	if err != nil {
		return err
	}
	defer client.Close()
	q, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var chain, price hexutil.Big
	var version string
	if err := client.CallContext(q, &chain, "eth_chainId"); err != nil {
		return err
	}
	if err := client.CallContext(q, &price, "eth_gasPrice"); err != nil {
		return err
	}
	if err := client.CallContext(q, &version, "web3_clientVersion"); err != nil {
		return err
	}
	as, err := loadAccounts()
	if err != nil {
		return err
	}
	for _, a := range as {
		var balance hexutil.Big
		if err := client.CallContext(q, &balance, "eth_getBalance", a.address, "latest"); err != nil {
			return err
		}
		if (*big.Int)(&balance).Sign() <= 0 {
			return fmt.Errorf("unfunded PQC account %s", a.address)
		}
	}
	cols := []string{"study", "scenario", "arrival", "target_ev_s", "batch_size", "iteration", "submitted_events", "committed_events", "rejected_txs", "completion_pct", "committed_ev_s", "p50_e2e_ms", "p95_e2e_ms", "p99_e2e_ms", "scheduled_events", "unsent_events", "timed_out_txs", "receipt_rpc_errors", "max_send_lag_ms", "window_committed_ev_s", "observation_s", "seed"}
	r, err := newResults(c.outDir, "experiment_7a_workload_sensitivity.csv", cols, 5)
	if err != nil {
		return err
	}
	defer r.f.Close()
	for _, scenario := range []string{"saturation", "arrival_sensitivity"} {
		rates := []int{100, 500, 1000, 1500, 2000}
		patterns := []string{"uniform"}
		if scenario == "arrival_sensitivity" {
			rates = []int{500}
			patterns = []string{"uniform", "poisson", "bursty"}
		}
		for _, rate := range rates {
			for _, pattern := range patterns {
				dims := []string{"7A", scenario, pattern, fmt.Sprint(rate), "50"}
				var runs [][]float64
				for iteration := 1; iteration <= 3; iteration++ {
					fmt.Fprintf(os.Stderr, "7A %s %s rate=%d iteration=%d\n", scenario, pattern, rate, iteration)
					v, err := workload(ctx, client, as, (*big.Int)(&chain), (*big.Int)(&price), pattern, rate, iteration)
					if err != nil {
						return err
					}
					if err := r.sample(dims, iteration, v); err != nil {
						return err
					}
					runs = append(runs, v)
				}
				if err := r.cell(dims, runs); err != nil {
					return err
				}
			}
		}
	}
	fmt.Fprintf(summary, "\n## 7A: live workload saturation and arrival sensitivity\n\nRPC: %s; client: %s; chain ID: %s. Native pqc-full, 10 deterministic funded accounts, 50 events/tx, 128 bytes/event, 20 s arrival window, 3 independent runs/cell. Poisson uses event-level exponential intervals with seed 7000 + iteration. Bursty repeats 2 s idle then 2 s at twice the target rate. Incomplete final batches are excluded. Accounts have independent ordered send workers; signing and RPC are measured, with maximum send lag and unsent events reported to expose driver limits.\n\nE2E is per-event arrival (including batch formation, signing, and RPC) to successful mined receipt observation, polled every 100 ms in batches of at most 100. Receipt drain is capped at 60 s after batch availability. submitted_events counts attempted events, including RPC rejections; committed_events counts successful mined events through drain; completion_pct = committed/submitted. committed_ev_s divides committed events by max(20 s, last successful receipt time). window_committed_ev_s counts receipts observed inside 20 s only. Final scheduled batches permit 100 ms scheduling jitter. rejected_txs includes explicit RPC rejection and failed receipts; missing receipts are separate timeouts. A run with no commits has NaN latency percentiles.\n\n", c.rpcURL, version, (*big.Int)(&chain))
	writeTable(summary, r, []int{1, 2, 3, 6, 7, 9, 10, 12, 13, 18})
	fmt.Fprintln(summary, "\nCSV summary rows use iteration=mean/std/ci95_low/ci95_high for every numeric measure. std is sample standard deviation; 95% CIs use Student t (df=2). The two uniform/500 cells are measured separately. No monotonic saturation trend is assumed.")
	return nil
}
