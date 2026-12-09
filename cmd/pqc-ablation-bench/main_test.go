package main

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

func near(t *testing.T, got, want float64) {
	t.Helper()
	if math.IsNaN(got) || math.IsInf(got, 0) || math.Abs(got-want) > 1e-10*math.Max(1, math.Abs(want)) {
		t.Fatalf("got %.17g, want %.17g", got, want)
	}
}

func TestStatistics(t *testing.T) {
	s := summarize([]float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
	near(t, s.mean, 5.5)
	near(t, s.std, math.Sqrt(55.0/6))
	near(t, s.ci, 2.165850589668165)
	s = summarize([]float64{7, 7, 7, 7, 7, 7, 7, 7, 7, 7})
	near(t, s.mean, 7)
	near(t, s.std, 0)
	near(t, s.ci, 0)
}

func TestBenchmarkClockResolution(t *testing.T) {
	minUS := math.Inf(1)
	last := clockNow()
	for i := 0; i < 10000; i++ {
		now := clockNow()
		if now < last {
			t.Fatal("benchmark clock moved backwards")
		}
		if now > last {
			minUS = math.Min(minUS, float64(now-last)*1e6/clockHz)
		}
		last = now
	}
	if minUS >= 100 {
		t.Fatalf("clock resolution %.3f us is too coarse for seal batches", minUS)
	}
}

func TestAblationWorkloads(t *testing.T) {
	payloads, err := makePayloads()
	if err != nil {
		t.Fatal(err)
	}
	var sizes []float64
	for _, c := range ablations() {
		t.Run(c.name, func(t *testing.T) {
			w, err := makeWorkload(c, payloads)
			if err != nil {
				t.Fatal(err)
			}
			if len(w.txs) != 100 {
				t.Fatalf("got %d transactions", len(w.txs))
			}
			var total int
			for i, tx := range w.txs {
				if len(tx.Data()) != 6400 || !bytes.Equal(tx.Data(), payloads[i]) {
					t.Fatal("incorrect IoT payload")
				}
				encoded, err := rlp.EncodeToBytes(tx)
				if err != nil {
					t.Fatal(err)
				}
				total += len(encoded)
				var decoded types.Transaction
				if err := rlp.DecodeBytes(encoded, &decoded); err != nil {
					t.Fatal(err)
				}
				addr, err := w.verify(&decoded)
				if err != nil || addr != w.sender {
					t.Fatalf("roundtrip verification: %s, %v", addr, err)
				}
				if c.txProfile == "" {
					if tx.Type() != types.DynamicFeeTxType {
						t.Fatal("ECDSA baseline is not DynamicFeeTx")
					}
				} else {
					if tx.Type() != types.PQCTxType || tx.PQCDSAProfile() != c.txProfile {
						t.Fatal("wrong PQCTx/profile")
					}
					mode, ok := tx.PQCPubKeyMode()
					if !ok || (mode == types.PubKeyModeHash) != c.hash {
						t.Fatal("wrong key mode")
					}
					want := 1952
					if c.name == "B1_Uniform_MLDSA44" {
						want = 1312
					}
					if c.hash {
						want = 32
					}
					if len(tx.PQCPublicKey()) != want {
						t.Fatal("wrong public key field size")
					}
				}
			}
			near(t, w.avgBytes, float64(total)/100)
			sizes = append(sizes, w.avgBytes)
			// Repeat verification to detect accidental use of cached sender results.
			for _, workers := range []int{1, 4, 1, 4} {
				if err := verifyBlock(w, workers); err != nil {
					t.Fatal(err)
				}
			}
			// Mutate the signed payload, then decode into a fresh tx. All five
			// configurations must reject it, including the hash-key path.
			encoded, err := w.txs[0].MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			idx := bytes.Index(encoded, payloads[0])
			if idx < 0 {
				t.Fatal("payload missing from encoding")
			}
			encoded[idx] ^= 1
			var bad types.Transaction
			if err := bad.UnmarshalBinary(encoded); err != nil {
				t.Fatal(err)
			}
			w.txs[0] = &bad
			for _, workers := range []int{1, 4} {
				if err := verifyBlock(w, workers); err == nil {
					t.Fatal("accepted a tampered transaction")
				}
			}
		})
	}
	if len(sizes) == 5 {
		near(t, sizes[2], sizes[3])
		// 1,952 -> 32 key bytes, plus two bytes less RLP length prefix.
		near(t, sizes[3]-sizes[4], 1922)
	}
}

func TestPoA2Seals(t *testing.T) {
	for _, c := range ablations() {
		t.Run(c.name, func(t *testing.T) {
			s, err := newBlockSealer(c.sealProfile)
			if err != nil {
				t.Fatal(err)
			}
			want := 3732
			if c.sealProfile == "" {
				want = 65
			}
			if c.name == "B2_Uniform_MLDSA65" {
				want = 5261
			}
			if s.sealBytes != want {
				t.Fatalf("seal bytes %d, want %d", s.sealBytes, want)
			}
			h := s.header(1, common.Hash{})
			if len(h.Extra)-32 != want {
				t.Fatal("incorrect extra-data seal size")
			}
			// Every scheme must sign the same header preimage after stripping
			// its entire seal, including the uniform-65 counterfactual.
			ec, err := newBlockSealer("")
			if err != nil {
				t.Fatal(err)
			}
			if s.hash(h) != ec.hash(ec.header(1, common.Hash{})) {
				t.Fatal("inconsistent PoA2 preimage")
			}
			before := s.hash(h)
			if err := s.sign(h); err != nil {
				t.Fatal(err)
			}
			if s.hash(h) != before {
				t.Fatal("signing hash includes the seal")
			}
			if err := s.verify(h); err != nil {
				t.Fatal(err)
			}
			h.Extra[len(h.Extra)-1] ^= 1
			if err := s.verify(h); err == nil {
				t.Fatal("accepted tampered seal")
			}
		})
	}
}

func TestPrimitives(t *testing.T) {
	wantOps := []int{200, 200, 200, 200, 200, 20, 5}
	wantPK := []int{65, 1312, 1952, 2592, 2017, 32, 32}
	wantSig := []int{65, 2420, 3309, 4627, 3374, 17088, 7856}
	for i, p := range primitives() {
		t.Run(p.name, func(t *testing.T) {
			if p.ops != wantOps[i] || p.pkBytes != wantPK[i] || p.sigBytes != wantSig[i] {
				t.Fatal("wrong parameters")
			}
			pub, sec, err := p.keygen()
			if err != nil {
				t.Fatal(err)
			}
			pk, err := publicKeyBytes(pub)
			if err != nil || len(pk) != wantPK[i] {
				t.Fatalf("PK size: %d, %v", len(pk), err)
			}
			msg := crypto.Keccak256([]byte("T06 correctness"))
			sig, err := p.sign(sec, msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != wantSig[i] || !p.verify(pub, msg, sig) {
				t.Fatal("invalid generated signature")
			}
			badMsg := common.CopyBytes(msg)
			badMsg[0] ^= 1
			if p.verify(pub, badMsg, sig) {
				t.Fatal("accepted wrong message")
			}
			// Corrupt each half of the hybrid signature independently.
			positions := []int{0}
			if p.name == "Hybrid-ECDSA-MLDSA65" {
				positions = append(positions, 65)
			}
			for _, pos := range positions {
				bad := common.CopyBytes(sig)
				bad[pos] ^= 1
				if p.verify(pub, msg, bad) {
					t.Fatal("accepted corrupted signature")
				}
			}
			r, err := measureB(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"keygen_us_mean", "sign_us_mean", "verify_us_mean"} {
				if r[field] <= 0 {
					t.Fatal("nonpositive timing")
				}
			}
			for _, batch := range []int{1, 10, 50, 100} {
				field := "wire_b" + strconv.Itoa(batch) + "_bytes_per_ev"
				near(t, r[field], float64(110+wantPK[i]+wantSig[i])/float64(batch)+128)
			}
		})
	}
}

func TestMeasurementAAccounting(t *testing.T) {
	payloads, err := makePayloads()
	if err != nil {
		t.Fatal(err)
	}
	r, err := measureA(ablations()[4], payloads, 0)
	if err != nil {
		t.Fatal(err)
	}
	wire := r["header_seal_bytes"] + 100*r["avg_tx_bytes"]
	near(t, r["block_wire_kb"], wire/1024)
	near(t, r["wire_bytes_per_event"], wire/5000)
	near(t, r["annual_storage_gb_at_500evs"], wire/5000*500*86400*365/(1<<30))
	for _, key := range []string{"seal_sign_us", "seal_verify_us", "block_tx_verify_ms", "block_tx_verify_par4_ms"} {
		if r[key] <= 0 {
			t.Fatalf("nonpositive %s", key)
		}
	}
}

func TestCSVAndSummary(t *testing.T) {
	dir := t.TempDir()
	for _, studyB := range []bool{false, true} {
		metrics, file, count := aMetrics, aFile, 5
		if studyB {
			metrics, file, count = bMetrics, bFile, 7
		}
		results := make([]result, count)
		for k := range results {
			r := &results[k]
			r.name, r.ops = "test-"+strconv.Itoa(k), 20
			for i := 1; i <= iterations; i++ {
				s := sample{}
				for _, m := range metrics {
					s[m.name] = float64(i)
				}
				r.rows = append(r.rows, s)
			}
		}
		path := filepath.Join(dir, file)
		if err := writeCSV(path, results, metrics, studyB); err != nil {
			t.Fatal(err)
		}
		rows, err := readCSV(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 11*count {
			t.Fatal("incorrect raw/summary row count")
		}
		for _, row := range rows {
			for _, m := range metrics {
				v, err := strconv.ParseFloat(row[m.name], 64)
				if err != nil {
					t.Fatal(err)
				}
				if row["row_type"] == "summary" {
					near(t, v, 5.5)
					sd, err := strconv.ParseFloat(row[m.prefix+"_std"], 64)
					if err != nil {
						t.Fatal(err)
					}
					near(t, sd, math.Sqrt(55.0/6))
					ci, err := strconv.ParseFloat(row[m.prefix+"_ci95"], 64)
					if err != nil {
						t.Fatal(err)
					}
					near(t, ci, 2.165850589668165)
					if row["n"] != "10" || row["iteration"] != "" {
						t.Fatal("wrong summary metadata")
					}
				} else {
					i, err := strconv.Atoi(row["iteration"])
					if err != nil {
						t.Fatal(err)
					}
					near(t, v, float64(i))
					if row[m.prefix+"_std"] != "" || row[m.prefix+"_ci95"] != "" {
						t.Fatal("raw row has invented uncertainty")
					}
				}
			}
			if studyB {
				sign, _ := strconv.ParseFloat(row["sign_us_mean"], 64)
				rate, err := strconv.ParseFloat(row["max_1core_sign_ev_s_b50"], 64)
				if err != nil {
					t.Fatal(err)
				}
				near(t, rate, 50e6/sign)
			}
		}
	}
	if err := writeSummary(dir, "test machine metadata"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "T06_SUMMARY.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"test machine metadata", "5.500 ± 3.028 [3.334, 7.666]", aFile, bFile} {
		if !strings.Contains(string(data), expected) {
			t.Fatalf("summary missing %q", expected)
		}
	}
	if err := writeCSV(filepath.Join(dir, "bad.csv"), []result{{name: "bad"}}, aMetrics, false); err == nil {
		t.Fatal("accepted missing iterations")
	}
	if _, err := readCSV(filepath.Join(dir, "missing.csv")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected error: %v", err)
	}
}
