package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/rand"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/poa2"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

type blockPayload struct {
	wire []byte
	mode string
	// Hash-mode keys model a previously registered consensus-state registry.
	registry map[common.Hash][]byte
	producer common.Address
}

func makeBlock(mode string, iteration int) (blockPayload, error) {
	p := blockPayload{mode: mode, registry: make(map[common.Hash][]byte)}
	as, err := loadAccounts()
	if err != nil {
		return p, err
	}
	chain, price := big.NewInt(1337), big.NewInt(2_000_000_000)
	ec, err := crypto.HexToECDSA(testPrivateKeys[0])
	if err != nil {
		return p, err
	}
	var txs []*types.Transaction
	for i := 0; i < 100; i++ {
		a := as[i%len(as)]
		a.nonce = uint64(i / len(as))
		data := make([]byte, 50*128)
		for j := range data {
			data[j] = byte(i + j + iteration)
		}
		var tx *types.Transaction
		if mode == "ECDSA" {
			to := crypto.PubkeyToAddress(ec.PublicKey)
			tx, err = types.SignTx(types.NewTx(&types.DynamicFeeTx{ChainID: chain, Nonce: uint64(i), GasTipCap: price, GasFeeCap: price, Gas: 277000, To: &to, Value: new(big.Int), Data: data}), types.NewLondonSigner(chain), ec)
		} else {
			tx, err = signPQC(a, chain, price, data, mode == "TieredCAL-Hash")
			p.registry[crypto.Keccak256Hash(a.pub)] = a.pub
		}
		if err != nil {
			return p, err
		}
		txs = append(txs, tx)
	}
	h := &types.Header{Number: big.NewInt(int64(iteration)), Difficulty: big.NewInt(1), GasLimit: 30_000_000, Time: uint64(iteration), UncleHash: types.EmptyUncleHash, TxHash: types.DeriveSha(types.Transactions(txs), trie.NewStackTrie(nil)), ReceiptHash: types.EmptyReceiptsHash}
	if mode == "ECDSA" {
		h.Extra = poa2.EncodeNonEpochExtra(nil)
		p.producer = crypto.PubkeyToAddress(ec.PublicKey)
		h.Coinbase = p.producer
		sig, e := crypto.Sign(poa2.SealHash(h).Bytes(), ec)
		if e != nil {
			return p, e
		}
		h.Extra = poa2.SealIntoExtra(h.Extra, sig)
	} else {
		pub, sec, e := pqc.DSAKeyGenFromSeed(pqc.ProfileConsensus, crypto.Keccak256([]byte("T07 consensus producer")))
		if e != nil {
			return p, e
		}
		p.producer = pqc.PubkeyToAddress(pub)
		h.Coinbase = p.producer
		h.Extra = poa2.EncodeNonEpochExtraPQC(nil)
		sig, e := pqc.DSASign(pqc.ProfileConsensus, sec, poa2.PQCSealHash(h).Bytes())
		if e != nil {
			return p, e
		}
		h.Extra, err = poa2.SealIntoPQCExtra(h.Extra, pub, sig)
		if err != nil {
			return p, err
		}
	}
	b := types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: txs})
	p.wire, err = rlp.EncodeToBytes(b)
	return p, err
}

// Decode a fresh block for every validator. Call signer methods directly so the
// Transaction sender cache cannot replace real cryptographic verification.
func verifyBlock(wire []byte, p blockPayload) error {
	var b types.Block
	if err := rlp.DecodeBytes(wire, &b); err != nil {
		return err
	}
	h := b.Header()
	txs := b.Transactions()
	if len(txs) != 100 {
		return errors.New("block must contain 100 transactions")
	}
	if types.DeriveSha(txs, trie.NewStackTrie(nil)) != h.TxHash {
		return errors.New("transaction root mismatch")
	}
	if p.mode == "ECDSA" {
		if len(h.Extra) != 32+65 {
			return errors.New("invalid ECDSA seal size")
		}
		pub, err := crypto.SigToPub(poa2.SealHash(h).Bytes(), h.Extra[32:])
		if err != nil {
			return err
		}
		if crypto.PubkeyToAddress(*pub) != p.producer {
			return errors.New("wrong ECDSA producer")
		}
	} else {
		pub, sig, err := poa2.ExtractPQCSeal(h.Extra)
		if err != nil {
			return err
		}
		if pqc.PubkeyToAddress(pub) != p.producer || !pqc.DSAVerify(pqc.ProfileConsensus, pub, poa2.PQCSealHash(h).Bytes(), sig) {
			return errors.New("invalid ML-DSA-44 seal")
		}
	}
	chain := big.NewInt(1337)
	ps := types.MakePQCSigner(chain)
	es := types.NewLondonSigner(chain)
	workers := min(4, runtime.GOMAXPROCS(0))
	jobs := make(chan int, len(txs))
	errs := make([]error, len(txs))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				tx := txs[i]
				if len(tx.Data()) != 50*128 {
					errs[i] = errors.New("wrong event payload size")
					continue
				}
				switch p.mode {
				case "ECDSA":
					if tx.Type() != types.DynamicFeeTxType {
						errs[i] = errors.New("expected ECDSA transaction")
						continue
					}
					_, errs[i] = es.Sender(tx)
				case "TieredCAL-Full":
					_, errs[i] = ps.Sender(tx)
				case "TieredCAL-Hash":
					// The public key is resolved independently at each node from its registry.
					key := p.registry[common.BytesToHash(tx.PQCPublicKey())]
					_, errs[i] = ps.SenderWithPublicKey(tx, key)
				}
			}
		}()
	}
	for i := range txs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// A seeded relabelling of a generalized de Bruijn digraph. With F^2 >= N,
// every destination is reachable within two hops; self-edges are replaced by
// unused peers. This preserves reachability and gives exactly F distinct peers.
func overlay(n int, seed int64) [][]int {
	f := min(n-1, max(4, int(math.Ceil(math.Sqrt(float64(n))))+1))
	perm := rand.New(rand.NewSource(seed)).Perm(n)
	edges := make([][]int, n)
	for i := 0; i < n; i++ {
		seen := map[int]bool{i: true}
		for k := 0; k < f; k++ {
			j := (i*f + k) % n
			if !seen[j] {
				edges[perm[i]] = append(edges[perm[i]], perm[j])
				seen[j] = true
			}
		}
		for j := 0; len(edges[perm[i]]) < f; j++ {
			if !seen[j] {
				edges[perm[i]] = append(edges[perm[i]], perm[j])
				seen[j] = true
			}
		}
	}
	return edges
}

// fabric is the single-block entry point used by integration tests.
func fabric(ctx context.Context, n int, p blockPayload, wan time.Duration, seed int64) ([]float64, error) {
	runs, err := fabricCell(ctx, n, []blockPayload{p}, wan, seed)
	if err != nil {
		return nil, err
	}
	return runs[0], nil
}

type fabricRun struct {
	payload   blockPayload
	start     time.Time
	seen      []atomic.Bool
	commits   chan float64
	delivered chan struct{}
	total     atomic.Int64
	sends     sync.WaitGroup
}

// A cell retains its TCP peer connections across iterations, as devp2p does.
// Besides excluding connection setup from propagation, this avoids Windows
// ephemeral-port exhaustion from thousands of short-lived TIME_WAIT sockets.
func fabricCell(parent context.Context, n int, blocks []blockPayload, wan time.Duration, seed int64) ([][]float64, error) {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	edges := overlay(n, seed)
	listeners := make([]net.Listener, n)
	links := make([][]net.Conn, n)
	var acceptors, readers, sends sync.WaitGroup
	defer func() {
		cancel()
		for _, l := range listeners {
			if l != nil {
				l.Close()
			}
		}
		for _, peers := range links {
			for _, conn := range peers {
				if conn != nil {
					conn.Close()
				}
			}
		}
		// No reader can be added after all accept loops stop.
		acceptors.Wait()
		readers.Wait()
		sends.Wait()
	}()
	for i := range listeners {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listeners[i] = l
		links[i] = make([]net.Conn, n)
	}
	failures := make(chan error, 1)
	report := func(err error) {
		select {
		case failures <- err:
		default:
		}
	}
	var active atomic.Pointer[fabricRun]
	receive := func(run *fabricRun, node int, wire []byte) {
		if !run.seen[node].CompareAndSwap(false, true) {
			return
		}
		if err := verifyBlock(wire, run.payload); err != nil {
			report(err)
			return
		}
		verified := float64(time.Since(run.start)) / float64(time.Millisecond)
		for _, peer := range edges[node] {
			run.sends.Add(1)
			sends.Add(1)
			go func(peer int) {
				defer run.sends.Done()
				defer sends.Done()
				if err := pause(ctx, wan); err != nil {
					report(err)
					return
				}
				conn := links[node][peer]
				if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
					report(err)
					return
				}
				var size [4]byte
				binary.BigEndian.PutUint32(size[:], uint32(len(wire)))
				written, err := io.Copy(conn, io.MultiReader(bytes.NewReader(size[:]), bytes.NewReader(wire)))
				run.total.Add(written)
				if err != nil {
					report(err)
				}
			}(peer)
		}
		run.commits <- verified
	}
	for node, l := range listeners {
		acceptors.Add(1)
		go func(node int, l net.Listener) {
			defer acceptors.Done()
			for {
				conn, err := l.Accept()
				if err != nil {
					if ctx.Err() == nil {
						report(err)
					}
					return
				}
				readers.Add(1)
				go func(conn net.Conn) {
					defer readers.Done()
					defer conn.Close()
					for {
						conn.SetReadDeadline(time.Now().Add(10 * time.Second))
						var size [4]byte
						if _, err := io.ReadFull(conn, size[:]); err != nil {
							if ctx.Err() == nil {
								report(err)
							}
							return
						}
						run := active.Load()
						if run == nil || int(binary.BigEndian.Uint32(size[:])) != len(run.payload.wire) {
							report(errors.New("unexpected block frame size"))
							return
						}
						wire := make([]byte, len(run.payload.wire))
						if _, err := io.ReadFull(conn, wire); err != nil {
							report(err)
							return
						}
						receive(run, node, wire)
						run.delivered <- struct{}{}
					}
				}(conn)
			}
		}(node, l)
	}
	// Establish exactly N*F directed peer streams before measuring any blocks.
	// Each stream has one writer per run; the delivery barrier prevents overlap.
	for node, peers := range edges {
		for _, peer := range peers {
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", listeners[peer].Addr().String())
			if err != nil {
				return nil, err
			}
			links[node][peer] = conn
		}
	}
	var results [][]float64
	for _, p := range blocks {
		run := &fabricRun{payload: p, seen: make([]atomic.Bool, n), commits: make(chan float64, n), delivered: make(chan struct{}, n*len(edges[0]))}
		run.start = time.Now()
		active.Store(run)
		receive(run, 0, p.wire)
		var latencies []float64
		for len(latencies) < n {
			select {
			case v := <-run.commits:
				latencies = append(latencies, v)
			case err := <-failures:
				return nil, err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// Every node registers all forwarding jobs before reporting its commit.
		run.sends.Wait()
		for i := 0; i < n*len(edges[0]); i++ {
			select {
			case <-run.delivered:
			case err := <-failures:
				return nil, err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		p50, p95, _ := quantiles(latencies)
		maximum := latencies[len(latencies)-1]
		mb := float64(run.total.Load()) / 1e6
		results = append(results, []float64{float64(len(p.wire)), float64(len(edges[0])), p50, p95, maximum, mb, mb / float64(n), 100 * (3000 - maximum) / 3000})
	}
	return results, nil
}

func run7B(ctx context.Context, c config, summary io.Writer) error {
	cols := []string{"validators_n", "mode", "wan_oneway_ms", "iteration", "block_bytes", "gossip_fanout", "p50_commit_ms", "p95_commit_ms", "max_commit_ms", "total_fabric_mb", "per_node_avg_mb", "margin_vs_3000ms_pct"}
	r, err := newResults(c.outDir, "experiment_7b_validator_scale.csv", cols, 3)
	if err != nil {
		return err
	}
	defer r.f.Close()
	for _, mode := range []string{"ECDSA", "TieredCAL-Full", "TieredCAL-Hash"} {
		// Fresh block per iteration; identical iteration payload across N/WAN cells.
		blocks := make([]blockPayload, 5)
		for i := range blocks {
			blocks[i], err = makeBlock(mode, i+1)
			if err != nil {
				return err
			}
		}
		for _, n := range []int{6, 12, 24, 36} {
			for _, wan := range []int{0, 20, 50} {
				dims := []string{fmt.Sprint(n), mode, fmt.Sprint(wan)}
				fmt.Fprintf(os.Stderr, "7B N=%d mode=%s WAN=%d iterations=5\n", n, mode, wan)
				runs, err := fabricCell(ctx, n, blocks, time.Duration(wan)*time.Millisecond, 7100)
				if err != nil {
					return err
				}
				for iteration, v := range runs {
					if err := r.sample(dims, iteration+1, v); err != nil {
						return err
					}
				}

				if err := r.cell(dims, runs); err != nil {
					return err
				}
			}
		}
	}
	fmt.Fprint(summary, "\n## 7B: controlled real-TCP validator fabric\n\nScope: independent localhost TCP listeners in one Go process, sharing this machine's CPU, memory and OS network stack. Fabric validators perform no database or disk I/O, so LevelDB/Pebble contention is excluded. EVM execution, txpool, chain import, fork choice, consensus voting/finality, and live devp2p protocol are not measured. With -rpc, the live 7A node remains running in the background until wrapper cleanup and shares host resources. This is a propagation plus cryptographic verification benchmark, not a deployed multi-machine PoA2 consensus throughput claim. commit means locally verified, not quorum finality.\n\nEach RLP-encoded Ethereum block contains 100 real signed transactions, each carrying 50 events of 128 bytes. ECDSA uses a real 65-byte PoA2 ECDSA seal and ECDSA tx verification. Both TieredCAL modes use a real ML-DSA-44 PoA2 seal (1312-byte key + 2420-byte signature) and 100 real ML-DSA-65 PQCTx verifications. Full carries full keys; Hash resolves hash references from a pre-registered in-memory key registry (registration costs excluded). Every node decodes fresh transactions, checks the transaction root, verifies the producer seal, and verifies all transactions with up to 4 parallel workers. Direct signer calls avoid sender-cache shortcuts. Origin verification is included in the N-node latency distribution.\n\nThe seeded, structured overlay uses exactly F=min(N-1,max(4,ceil(sqrt(N))+1)) distinct outgoing peers; its graph diameter is at most two hops for these N values. This models bounded-fanout block gossip, not exact eth/68 peer selection. Seed=7100; the same overlay is held fixed across iterations and WAN/mode comparisons for each N. Receivers verify before forwarding; first reception forwards once, duplicates still transfer in full and count toward bytes. One-way WAN delay is applied once before each outgoing TCP hop. Exactly N*F directed TCP streams are established before timing each cell and reused across its five iterations; connection setup is excluded. Each message includes a 4-byte length prefix. All N*F full-message deliveries finish before fabric traffic is recorded. MB uses 1,000,000 bytes and counts application payload plus framing; TCP/IP overhead and acknowledgements are excluded. per_node_avg_mb is aggregate transmitted bytes/N, not send+receive traffic. margin_vs_3000ms_pct=100*(3000-max_commit_ms)/3000.\n\nFive iterations per cell. Percentiles use nearest rank across N node verification times; CSV summary rows report mean, sample std and Student-t 95% CI (df=4) across runs. CIs are untruncated, so bounds on percentages may cross 0 or 100. No performance conclusion should be generalized beyond this host and fabric scope.\n")
	writeTable(summary, r, []int{0, 1, 2, 4, 5, 6, 7, 8, 9, 11})
	return nil
}
