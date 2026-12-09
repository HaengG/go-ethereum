package main

import (
	"context"
	"encoding/csv"
	"math"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/poa2"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
)

func TestArrivalSchedules(t *testing.T) {
	for _, pattern := range []string{"uniform", "bursty", "poisson"} {
		a := arrivalBatches(pattern, 500, 20*time.Second, 7001)
		if !reflect.DeepEqual(a, arrivalBatches(pattern, 500, 20*time.Second, 7001)) {
			t.Fatal("non-deterministic schedule")
		}
		if pattern != "poisson" && len(a) != 200 {
			t.Fatalf("%s: %d batches", pattern, len(a))
		}
		var previous time.Duration
		for _, batch := range a {
			if len(batch.arrivals) != 50 {
				t.Fatal("partial batch")
			}
			for _, at := range batch.arrivals {
				if at <= previous || at > 20*time.Second {
					t.Fatalf("invalid arrival %v", at)
				}
				if pattern == "bursty" && (at-1)%(4*time.Second) < 2*time.Second {
					t.Fatalf("event in idle phase: %v", at)
				}
				previous = at
			}
		}
	}
	if reflect.DeepEqual(arrivalBatches("poisson", 500, 20*time.Second, 7001), arrivalBatches("poisson", 500, 20*time.Second, 7002)) {
		t.Fatal("Poisson seed has no effect")
	}
	// A large deterministic sample catches exponential scale and event/batch-rate errors.
	batches := arrivalBatches("poisson", 1000, 100*time.Second, 7001)
	if math.Abs(float64(len(batches)*50)-100000) > 2000 {
		t.Fatal("wrong Poisson arrival rate")
	}
}

func TestOverlayTwoHopReachability(t *testing.T) {
	for _, n := range []int{6, 12, 24, 36} {
		for seed := int64(7100); seed < 7105; seed++ {
			edges := overlay(n, seed)
			want := min(n-1, max(4, int(math.Ceil(math.Sqrt(float64(n))))+1))
			for from, peers := range edges {
				if len(peers) != want {
					t.Fatalf("N=%d: fanout %d", n, len(peers))
				}
				seen := map[int]bool{from: true}
				direct := make(map[int]bool)
				for _, peer := range peers {
					if peer == from || direct[peer] {
						t.Fatal("self or duplicate edge")
					}
					direct[peer] = true
					seen[peer] = true
					for _, second := range edges[peer] {
						seen[second] = true
					}
				}
				if len(seen) != n {
					t.Fatalf("N=%d origin=%d reaches only %d in two hops", n, from, len(seen))
				}
			}
		}
	}
}

func TestBlockCryptographyAndTCP(t *testing.T) {
	for _, mode := range []string{"ECDSA", "TieredCAL-Full", "TieredCAL-Hash"} {
		t.Run(mode, func(t *testing.T) {
			p, err := makeBlock(mode, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyBlock(p.wire, p); err != nil {
				t.Fatal(err)
			}
			var b types.Block
			if err := rlp.DecodeBytes(p.wire, &b); err != nil {
				t.Fatal(err)
			}
			for _, tx := range b.Transactions() {
				if mode != "ECDSA" {
					m, ok := tx.PQCPubKeyMode()
					want := uint8(types.PubKeyModeFull)
					if mode == "TieredCAL-Hash" {
						want = types.PubKeyModeHash
					}
					if !ok || m != want {
						t.Fatal("wrong PQCTx mode")
					}
				}
			}
			h := b.Header()
			h.Extra[len(h.Extra)-1] ^= 1
			bad, err := rlp.EncodeToBytes(types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: b.Transactions()}))
			if err != nil {
				t.Fatal(err)
			}
			if verifyBlock(bad, p) == nil {
				t.Fatal("tampered seal accepted")
			}
			// Preserve the header/root but change a transaction: body binding must fail.
			txs := append(types.Transactions(nil), b.Transactions()...)
			txs[0] = txs[1]
			bad, err = rlp.EncodeToBytes(types.NewBlockWithHeader(b.Header()).WithBody(types.Body{Transactions: txs}))
			if err != nil {
				t.Fatal(err)
			}
			if verifyBlock(bad, p) == nil {
				t.Fatal("tampered transaction body accepted")
			}
			// Give a bad transaction signature a matching root and valid block
			// seal. It must reach and fail actual transaction verification.
			txs = append(types.Transactions(nil), b.Transactions()...)
			if mode == "ECDSA" {
				// A bit flip can recover a different valid ECDSA sender; zero
				// signature scalars are unambiguously invalid.
				txs[0], err = txs[0].WithSignature(types.NewLondonSigner(big.NewInt(1337)), make([]byte, 65))
				if err != nil {
					t.Fatal(err)
				}
			} else {
				wire, err := txs[0].MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				wire[len(wire)-1] ^= 1
				var invalid types.Transaction
				if err := invalid.UnmarshalBinary(wire); err != nil {
					t.Fatal(err)
				}
				txs[0] = &invalid
			}
			h = b.Header()
			h.TxHash = types.DeriveSha(txs, trie.NewStackTrie(nil))
			if mode == "ECDSA" {
				ec, err := crypto.HexToECDSA(testPrivateKeys[0])
				if err != nil {
					t.Fatal(err)
				}
				sig, err := crypto.Sign(poa2.SealHash(h).Bytes(), ec)
				if err != nil {
					t.Fatal(err)
				}
				h.Extra = poa2.SealIntoExtra(h.Extra, sig)
			} else {
				pub, sec, err := pqc.DSAKeyGenFromSeed(pqc.ProfileConsensus, crypto.Keccak256([]byte("T07 consensus producer")))
				if err != nil {
					t.Fatal(err)
				}
				sig, err := pqc.DSASign(pqc.ProfileConsensus, sec, poa2.PQCSealHash(h).Bytes())
				if err != nil {
					t.Fatal(err)
				}
				h.Extra, err = poa2.SealIntoPQCExtra(h.Extra, pub, sig)
				if err != nil {
					t.Fatal(err)
				}
			}
			bad, err = rlp.EncodeToBytes(types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: txs}))
			if err != nil {
				t.Fatal(err)
			}
			if verifyBlock(bad, p) == nil {
				t.Fatal("invalid transaction signature accepted under valid block seal")
			}
			if mode == "TieredCAL-Hash" {
				withoutKeys := p
				withoutKeys.registry = nil
				if verifyBlock(p.wire, withoutKeys) == nil {
					t.Fatal("hash mode accepted without registered key")
				}
			}
			wan := time.Duration(0)
			if mode == "TieredCAL-Hash" {
				wan = 20 * time.Millisecond
			}
			v, err := fabric(context.Background(), 6, p, wan, 7100)
			if err != nil {
				t.Fatal(err)
			}
			wantMB := float64(6*4*(len(p.wire)+4)) / 1e6
			if math.Abs(v[5]-wantMB) > 1e-9 {
				t.Fatalf("fabric bytes: got %v, want %v", v[5], wantMB)
			}
			if v[2] <= 0 || v[3] < v[2] || v[4] < v[3] || v[4] < float64(wan/time.Millisecond) {
				t.Fatalf("invalid verification timing: %v", v)
			}
			if math.Abs(v[7]-100*(3000-v[4])/3000) > 1e-9 {
				t.Fatal("wrong 3s margin")
			}
			second, err := makeBlock(mode, 2)
			if err != nil {
				t.Fatal(err)
			}
			runs, err := fabricCell(context.Background(), 6, []blockPayload{p, second}, 0, 7100)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) != 2 || runs[0][5] != wantMB || runs[1][5] != float64(6*4*(len(second.wire)+4))/1e6 {
				t.Fatal("persistent peer streams did not deliver both complete blocks", runs)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := fabric(ctx, 6, p, wan, 7100); err == nil {
				t.Fatal("cancelled fabric succeeded")
			}
		})
	}
}

type receiptAPI struct{}

func (*receiptAPI) GetTransactionReceipt(hash common.Hash) *receipt {
	status := hexutil.Uint64(types.ReceiptStatusSuccessful)
	if hash == common.HexToHash("0x03") {
		return nil
	}
	if hash == common.HexToHash("0x02") {
		status = hexutil.Uint64(types.ReceiptStatusFailed)
	}
	block := hexutil.Big(*big.NewInt(1))
	return &receipt{Status: &status, BlockNumber: &block}
}

func TestReceiptAccounting(t *testing.T) {
	server := rpc.NewServer()
	if err := server.RegisterName("eth", new(receiptAPI)); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()
	defer server.Stop()
	client, err := rpc.Dial(httpServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	incoming := make(chan pendingTx, 3)
	for _, hash := range []string{"0x01", "0x02", "0x03"} {
		incoming <- pendingTx{common.HexToHash(hash), make([]time.Duration, 50)}
	}
	close(incoming)
	s := trackReceipts(ctx, client, incoming, time.Now(), time.Second, 200*time.Millisecond)
	if len(s.latencies) != 50 || s.failed != 1 || s.timedOut != 1 || s.windowEvents != 50 || s.rpcErrors != 0 {
		t.Fatalf("wrong receipt statistics: %+v", s)
	}
}

func TestStatisticsAndCSV(t *testing.T) {
	m, s, ci := statistics([]float64{1, 2, 3})
	if m != 2 || s != 1 || math.Abs(ci-4.3026527297/math.Sqrt(3)) > 1e-9 {
		t.Fatal("incorrect Student-t summary")
	}
	if !math.IsNaN(percentile(nil, .5)) {
		t.Fatal("empty latency distribution must not report zero")
	}
	dir := t.TempDir()
	r, err := newResults(dir, "test.csv", []string{"cell", "iteration", "value"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if err := r.sample([]string{"x"}, i, []float64{float64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.cell([]string{"x"}, [][]float64{{1}, {2}, {3}}); err != nil {
		t.Fatal(err)
	}
	r.f.Close()
	f, err := os.Open(filepath.Join(dir, "test.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 || rows[4][1] != "mean" || rows[4][2] != "2.000000" || rows[7][1] != "ci95_high" {
		t.Fatalf("unexpected CSV: %v", rows)
	}
	if err := r.write([]string{"wrong"}); err == nil {
		t.Fatal("wrong-length CSV row accepted")
	}
}

func TestConfig(t *testing.T) {
	if c, err := parseConfig([]string{"-rpc", "", "-out-dir", "results"}); err != nil || c.rpcURL != "" {
		t.Fatal(c, err)
	}
	for _, args := range [][]string{{"unexpected"}, {"-out-dir", ""}, {"-unknown"}} {
		if _, err := parseConfig(args); err == nil {
			t.Fatal("invalid args accepted", args)
		}
	}
}
