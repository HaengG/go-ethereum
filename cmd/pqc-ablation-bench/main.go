// pqc-ablation-bench runs the T06 same-machine synthetic block and primitive studies.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/poa2"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
)

const (
	iterations = 10
	warmups    = 2
	sealOps    = 20
	blockTxs   = 100
	batchSize  = 50
	eventBytes = 128
	envelope   = 110
	// Two-sided Student t critical value, df=9 (ten independent iteration means).
	t95   = 2.2621571627409915
	aFile = "experiment_6a_ablation.csv"
	bFile = "experiment_6b_sota_pqc.csv"
)

// Windows replaces these with QueryPerformanceCounter: Go's monotonic clock
// on this testbed quantizes some sub-millisecond seal batches to zero.
var (
	clockEpoch = time.Now()
	clockNow   = func() int64 { return time.Since(clockEpoch).Nanoseconds() }
	clockHz    = float64(1e9)
	clockName  = "Go monotonic clock"
)

func elapsedUS(start int64) float64 { return float64(clockNow()-start) * 1e6 / clockHz }

type metric struct {
	name string
	// prefix differs only for Study 6B timing columns, e.g. sign_us_mean.
	prefix string
}

var aMetrics = []metric{
	{"header_seal_bytes", "header_seal_bytes"}, {"seal_sign_us", "seal_sign_us"},
	{"seal_verify_us", "seal_verify_us"}, {"block_tx_verify_ms", "block_tx_verify_ms"},
	{"block_tx_verify_par4_ms", "block_tx_verify_par4_ms"}, {"avg_tx_bytes", "avg_tx_bytes"},
	{"block_wire_kb", "block_wire_kb"}, {"wire_bytes_per_event", "wire_bytes_per_event"},
	{"annual_storage_gb_at_500evs", "annual_storage_gb_at_500evs"},
}

var bMetrics = []metric{
	{"pk_bytes", "pk_bytes"}, {"sig_bytes", "sig_bytes"},
	{"keygen_us_mean", "keygen_us"}, {"sign_us_mean", "sign_us"}, {"verify_us_mean", "verify_us"},
	{"wire_b1_bytes_per_ev", "wire_b1_bytes_per_ev"}, {"wire_b10_bytes_per_ev", "wire_b10_bytes_per_ev"},
	{"wire_b50_bytes_per_ev", "wire_b50_bytes_per_ev"}, {"wire_b100_bytes_per_ev", "wire_b100_bytes_per_ev"},
}

type sample map[string]float64
type result struct {
	name string
	ops  int
	rows []sample
}

type stats struct{ mean, std, ci float64 }

func summarize(v []float64) stats {
	var s stats
	for _, x := range v {
		s.mean += x
	}
	s.mean /= float64(len(v))
	for _, x := range v {
		s.std += (x - s.mean) * (x - s.mean)
	}
	s.std = math.Sqrt(s.std / float64(len(v)-1))
	s.ci = t95 * s.std / math.Sqrt(float64(len(v)))
	return s
}

type ablation struct {
	name                   string
	txProfile, sealProfile string
	hash                   bool
}

func ablations() []ablation {
	return []ablation{
		{name: "B0_ECDSA_Baseline"},
		{name: "B1_Uniform_MLDSA44", txProfile: pqc.ProfileConsensus, sealProfile: pqc.ProfileConsensus},
		{name: "B2_Uniform_MLDSA65", txProfile: pqc.ProfileStandard, sealProfile: pqc.ProfileStandard},
		{name: "B3_TieredCAL_Full", txProfile: pqc.ProfileStandard, sealProfile: pqc.ProfileConsensus},
		{name: "B4_TieredCAL_Hash", txProfile: pqc.ProfileStandard, sealProfile: pqc.ProfileConsensus, hash: true},
	}
}

type workload struct {
	txs      []*types.Transaction
	verify   func(*types.Transaction) (common.Address, error)
	sender   common.Address
	avgBytes float64
	root     common.Hash
}

func makePayloads() ([][]byte, error) {
	payloads := make([][]byte, blockTxs)
	for i := range payloads {
		payloads[i] = make([]byte, batchSize*eventBytes)
		if _, err := rand.Read(payloads[i]); err != nil {
			return nil, err
		}
	}
	return payloads, nil
}

func makeWorkload(c ablation, payloads [][]byte) (*workload, error) {
	w := &workload{}
	chainID := big.NewInt(900520900520)
	to := common.HexToAddress("0xdead")
	var signTx func(int, []byte) (*types.Transaction, error)
	if c.txProfile == "" {
		key, err := crypto.GenerateKey()
		if err != nil {
			return nil, err
		}
		signer := types.NewLondonSigner(chainID)
		w.sender = crypto.PubkeyToAddress(key.PublicKey)
		// Direct method call bypasses types.Sender's address cache on every pass.
		w.verify = signer.Sender
		signTx = func(i int, data []byte) (*types.Transaction, error) {
			return types.SignTx(types.NewTx(&types.DynamicFeeTx{
				ChainID: chainID, Nonce: uint64(i), GasTipCap: big.NewInt(1e9),
				GasFeeCap: big.NewInt(20e9), Gas: 200000, To: &to, Value: big.NewInt(0), Data: data,
			}), signer, key)
		}
	} else {
		cfg := pqc.DefaultConfig()
		cfg.TxDSAProfile = c.txProfile
		cal := pqc.NewTieredCAL(cfg)
		pub, sec, err := cal.DSAKeyGen(pqc.TierStandard)
		if err != nil {
			return nil, err
		}
		signer := types.NewPQCSigner(chainID, cal)
		w.sender = cal.PubkeyToAddress(pub)
		w.verify = signer.Sender
		if c.hash {
			// The registry-resolved full key is supplied outside the timed section;
			// SenderWithPublicKey still checks the reference and signature each time.
			w.verify = func(tx *types.Transaction) (common.Address, error) {
				return signer.SenderWithPublicKey(tx, pub)
			}
		}
		signTx = func(i int, data []byte) (*types.Transaction, error) {
			mode, keyField := uint8(types.PubKeyModeFull), pub
			if c.hash {
				mode, keyField = types.PubKeyModeHash, crypto.Keccak256(pub)
			}
			return types.SignPQCTx(types.NewTx(&types.PQCTx{
				ChainID: chainID, Nonce: uint64(i), GasTipCap: big.NewInt(1e9),
				GasFeeCap: big.NewInt(20e9), Gas: 200000, To: &to, Value: big.NewInt(0), Data: data,
				DSAProfile: c.txProfile, PubKeyMode: mode, PublicKey: keyField,
			}), signer, sec)
		}
	}
	var encoded bytes.Buffer
	for i, data := range payloads {
		tx, err := signTx(i, data)
		if err != nil {
			return nil, err
		}
		// EncodeRLP includes the RLP string wrapper for a typed transaction in a block.
		if err := tx.EncodeRLP(&encoded); err != nil {
			return nil, err
		}
		w.txs = append(w.txs, tx)
	}
	w.avgBytes = float64(encoded.Len()) / float64(len(w.txs))
	// A synthetic commitment, not an Ethereum transaction-trie root.
	w.root = crypto.Keccak256Hash(encoded.Bytes())
	return w, nil
}

func verifyBlock(w *workload, workers int) error {
	check := func(tx *types.Transaction) error {
		addr, err := w.verify(tx)
		if err != nil {
			return err
		}
		if addr != w.sender {
			return errors.New("unexpected transaction sender")
		}
		return nil
	}
	if workers == 1 {
		for _, tx := range w.txs {
			if err := check(tx); err != nil {
				return err
			}
		}
		return nil
	}
	// Four workers, each assigned a disjoint stripe. Include launch/join overhead.
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := worker; i < len(w.txs); i += workers {
				if err := check(w.txs[i]); err != nil {
					errs[worker] = err
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	return errors.Join(errs...)
}

type blockSealer struct {
	profile   string
	sealBytes int
	cal       pqc.TieredCAL
	pub, sec  []byte
	ec        *ecdsa.PrivateKey
}

func newBlockSealer(profile string) (*blockSealer, error) {
	s := &blockSealer{profile: profile}
	if profile == "" {
		key, err := crypto.GenerateKey()
		if err != nil {
			return nil, err
		}
		s.ec, s.pub, s.sealBytes = key, crypto.FromECDSAPub(&key.PublicKey), crypto.SignatureLength
	} else {
		cfg := pqc.DefaultConfig()
		cfg.ConsensusDSAProfile = profile
		s.cal = pqc.NewTieredCAL(cfg)
		pub, sec, err := s.cal.DSAKeyGen(pqc.TierConsensus)
		if err != nil {
			return nil, err
		}
		s.pub, s.sec = pub, sec
		s.sealBytes = len(pub) + s.cal.ProfileFor(pqc.TierConsensus).SignatureSize
	}
	return s, nil
}

func (s *blockSealer) header(number uint64, root common.Hash) *types.Header {
	extra := make([]byte, 32+s.sealBytes)
	if s.profile == pqc.ProfileConsensus {
		extra = poa2.EncodeNonEpochExtraPQC(nil)
	}
	period := uint64(1)
	if number%2 == 0 {
		period = 3
	}
	return &types.Header{Number: new(big.Int).SetUint64(number), Difficulty: big.NewInt(2),
		GasLimit: 30000000, GasUsed: 20000000, Time: 1700000000 + number*period,
		TxHash: root, Extra: extra, BaseFee: big.NewInt(1e9)}
}

func (s *blockSealer) hash(h *types.Header) common.Hash {
	if s.profile == pqc.ProfileConsensus {
		return poa2.PQCSealHash(h)
	}
	if s.profile == "" {
		return poa2.SealHash(h)
	}
	// PoA2 fixes its PQC codec to ML-DSA-44. The uniform-65 counterfactual
	// uses the identical signing preimage, with its larger seal fully stripped.
	cpy := *h
	cpy.Extra = append(common.CopyBytes(h.Extra[:len(h.Extra)-s.sealBytes]), make([]byte, 65)...)
	return poa2.SealHash(&cpy)
}

func (s *blockSealer) sign(h *types.Header) error {
	digest := s.hash(h)
	var sig []byte
	var err error
	if s.ec != nil {
		sig, err = crypto.Sign(digest[:], s.ec)
	} else {
		sig, err = s.cal.DSASign(pqc.TierConsensus, s.sec, digest[:])
	}
	if err != nil {
		return err
	}
	if s.profile == pqc.ProfileConsensus {
		h.Extra, err = poa2.SealIntoPQCExtra(h.Extra, s.pub, sig)
	} else if s.ec != nil {
		h.Extra = poa2.SealIntoExtra(h.Extra, sig)
	} else {
		copy(h.Extra[32:], s.pub)
		copy(h.Extra[32+len(s.pub):], sig)
	}
	return err
}

func (s *blockSealer) verify(h *types.Header) error {
	digest := s.hash(h)
	if s.ec != nil {
		pub, err := crypto.Ecrecover(digest[:], h.Extra[len(h.Extra)-65:])
		if err != nil {
			return err
		}
		if !bytes.Equal(pub, s.pub) {
			return errors.New("invalid ECDSA seal")
		}
		return nil
	}
	pub, sig := h.Extra[32:32+len(s.pub)], h.Extra[32+len(s.pub):]
	if s.profile == pqc.ProfileConsensus {
		var err error
		pub, sig, err = poa2.ExtractPQCSeal(h.Extra)
		if err != nil {
			return err
		}
	}
	if !bytes.Equal(pub, s.pub) || !s.cal.DSAVerify(pqc.TierConsensus, pub, digest[:], sig) {
		return errors.New("invalid PQC seal")
	}
	return nil
}

func measureA(c ablation, payloads [][]byte, iteration int) (sample, error) {
	w, err := makeWorkload(c, payloads)
	if err != nil {
		return nil, err
	}
	s, err := newBlockSealer(c.sealProfile)
	if err != nil {
		return nil, err
	}
	headers := make([]*types.Header, sealOps)
	for i := range headers {
		headers[i] = s.header(uint64(i+1), w.root)
	}
	start := clockNow()
	for _, h := range headers {
		if err := s.sign(h); err != nil {
			return nil, err
		}
	}
	signUS := elapsedUS(start) / sealOps
	start = clockNow()
	for _, h := range headers {
		if err := s.verify(h); err != nil {
			return nil, err
		}
	}
	verifyUS := elapsedUS(start) / sealOps
	r := sample{"header_seal_bytes": float64(s.sealBytes), "seal_sign_us": signUS,
		"seal_verify_us": verifyUS, "avg_tx_bytes": w.avgBytes}
	workers := []int{1, 4}
	if iteration%2 != 0 {
		workers = []int{4, 1}
	}
	for _, n := range workers {
		start = clockNow()
		if err := verifyBlock(w, n); err != nil {
			return nil, err
		}
		name := "block_tx_verify_ms"
		if n == 4 {
			name = "block_tx_verify_par4_ms"
		}
		r[name] = elapsedUS(start) / 1000
	}
	for _, name := range []string{"seal_sign_us", "seal_verify_us", "block_tx_verify_ms", "block_tx_verify_par4_ms"} {
		if r[name] <= 0 {
			return nil, fmt.Errorf("nonpositive timing for %s", name)
		}
	}
	wire := float64(s.sealBytes) + blockTxs*w.avgBytes
	r["block_wire_kb"] = wire / 1024
	r["wire_bytes_per_event"] = wire / (blockTxs * batchSize)
	r["annual_storage_gb_at_500evs"] = r["wire_bytes_per_event"] * 500 * 86400 * 365 / (1 << 30)
	return r, nil
}

func runA() ([]result, error) {
	configs := ablations()
	results := make([]result, len(configs))
	for i, c := range configs {
		results[i] = result{name: c.name, ops: sealOps}
	}
	for iteration := -warmups; iteration < iterations; iteration++ {
		payloads, err := makePayloads()
		if err != nil {
			return nil, err
		}
		for offset := range configs {
			i := (iteration + warmups + offset) % len(configs)
			r, err := measureA(configs[i], payloads, iteration)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", configs[i].name, err)
			}
			if iteration >= 0 {
				results[i].rows = append(results[i].rows, r)
			}
		}
		fmt.Printf("6A iteration %d/%d complete (first %d discarded)\n", iteration+warmups+1, iterations+warmups, warmups)
	}
	return results, nil
}

// Study 6B uses in-memory primitive keys, independently of the serialized CAL
// adapter and hardened transaction checks measured in Study 6A.
type primitive struct {
	name                   string
	ops, pkBytes, sigBytes int
	keygen                 func() (any, any, error)
	sign                   func(any, []byte) ([]byte, error)
	verify                 func(any, []byte, []byte) bool
}

func ecdsaPrimitive() primitive {
	return primitive{
		name: "ECDSA-secp256k1", ops: 200, pkBytes: 65, sigBytes: 65,
		keygen: func() (any, any, error) {
			key, err := crypto.GenerateKey()
			if err != nil {
				return nil, nil, err
			}
			return crypto.FromECDSAPub(&key.PublicKey), key, nil
		},
		sign: func(key any, msg []byte) ([]byte, error) { return crypto.Sign(msg, key.(*ecdsa.PrivateKey)) },
		verify: func(key any, msg, sig []byte) bool {
			return len(sig) == 65 && sig[64] <= 1 && crypto.VerifySignature(key.([]byte), msg, sig[:64])
		},
	}
}

func mldsaPrimitive(s sign.Scheme) primitive {
	return primitive{
		name: s.Name(), ops: 200, pkBytes: s.PublicKeySize(), sigBytes: s.SignatureSize(),
		keygen: func() (any, any, error) { return s.GenerateKey() },
		sign:   func(key any, msg []byte) ([]byte, error) { return s.Sign(key.(sign.PrivateKey), msg, nil), nil },
		verify: func(key any, msg, sig []byte) bool { return s.Verify(key.(sign.PublicKey), msg, sig, nil) },
	}
}

type hybridKey struct{ ec, ml any }

func hybridPrimitive() primitive {
	ec, ml := ecdsaPrimitive(), mldsaPrimitive(mldsa65.Scheme())
	return primitive{
		name: "Hybrid-ECDSA-MLDSA65", ops: 200, pkBytes: ec.pkBytes + ml.pkBytes, sigBytes: ec.sigBytes + ml.sigBytes,
		keygen: func() (any, any, error) {
			ep, es, err := ec.keygen()
			if err != nil {
				return nil, nil, err
			}
			mp, ms, err := ml.keygen()
			return hybridKey{ep, mp}, hybridKey{es, ms}, err
		},
		sign: func(key any, msg []byte) ([]byte, error) {
			k := key.(hybridKey)
			a, err := ec.sign(k.ec, msg)
			if err != nil {
				return nil, err
			}
			b, err := ml.sign(k.ml, msg)
			return append(a, b...), err
		},
		verify: func(key any, msg, sig []byte) bool {
			if len(sig) != ec.sigBytes+ml.sigBytes {
				return false
			}
			k := key.(hybridKey)
			return ec.verify(k.ec, msg, sig[:ec.sigBytes]) && ml.verify(k.ml, msg, sig[ec.sigBytes:])
		},
	}
}

func slhPrimitive(id slhdsa.ID, ops, sigBytes int) primitive {
	return primitive{
		name: id.String(), ops: ops, pkBytes: 32, sigBytes: sigBytes,
		keygen: func() (any, any, error) {
			pub, sec, err := slhdsa.GenerateKey(rand.Reader, id)
			return &pub, &sec, err
		},
		sign: func(key any, msg []byte) ([]byte, error) {
			return slhdsa.SignDeterministic(key.(*slhdsa.PrivateKey), slhdsa.NewMessage(msg), nil)
		},
		verify: func(key any, msg, sig []byte) bool {
			return slhdsa.Verify(key.(*slhdsa.PublicKey), slhdsa.NewMessage(msg), sig, nil)
		},
	}
}

func primitives() []primitive {
	return []primitive{ecdsaPrimitive(), mldsaPrimitive(mldsa44.Scheme()), mldsaPrimitive(mldsa65.Scheme()),
		mldsaPrimitive(mldsa87.Scheme()), hybridPrimitive(),
		slhPrimitive(slhdsa.SHA2_128f, 20, 17088), slhPrimitive(slhdsa.SHA2_128s, 5, 7856)}
}

func publicKeyBytes(key any) ([]byte, error) {
	switch key := key.(type) {
	case []byte:
		return key, nil
	case sign.PublicKey:
		return key.MarshalBinary()
	case *slhdsa.PublicKey:
		return key.MarshalBinary()
	case hybridKey:
		ec, err := publicKeyBytes(key.ec)
		if err != nil {
			return nil, err
		}
		ml, err := publicKeyBytes(key.ml)
		return append(common.CopyBytes(ec), ml...), err
	default:
		return nil, errors.New("unknown public key type")
	}
}

func measureB(p primitive) (sample, error) {
	// Fresh keys each iteration. Random messages are prepared outside the timer.
	messages := make([][32]byte, p.ops)
	sigs := make([][]byte, p.ops)
	for i := range messages {
		if _, err := rand.Read(messages[i][:]); err != nil {
			return nil, err
		}
	}
	var pub, sec any
	start := clockNow()
	for i := 0; i < p.ops; i++ {
		var err error
		pub, sec, err = p.keygen()
		if err != nil {
			return nil, err
		}
	}
	keygenUS := elapsedUS(start) / float64(p.ops)
	pk, err := publicKeyBytes(pub)
	if err != nil {
		return nil, err
	}
	if len(pk) != p.pkBytes {
		return nil, errors.New("unexpected public key size")
	}
	start = clockNow()
	for i := range messages {
		var err error
		sigs[i], err = p.sign(sec, messages[i][:])
		if err != nil {
			return nil, err
		}
	}
	signUS := elapsedUS(start) / float64(p.ops)
	// Size validation is outside signing/verification timers.
	for _, sig := range sigs {
		if len(sig) != p.sigBytes {
			return nil, errors.New("unexpected signature size")
		}
	}
	start = clockNow()
	for i := range messages {
		if !p.verify(pub, messages[i][:], sigs[i]) {
			return nil, errors.New("primitive verification failed")
		}
	}
	verifyUS := elapsedUS(start) / float64(p.ops)
	if keygenUS <= 0 || signUS <= 0 || verifyUS <= 0 {
		return nil, errors.New("nonpositive primitive timing")
	}
	r := sample{"pk_bytes": float64(len(pk)), "sig_bytes": float64(len(sigs[0])),
		"keygen_us_mean": keygenUS, "sign_us_mean": signUS, "verify_us_mean": verifyUS}
	for _, b := range []int{1, 10, 50, 100} {
		r[fmt.Sprintf("wire_b%d_bytes_per_ev", b)] = float64(envelope+p.pkBytes+p.sigBytes+b*eventBytes) / float64(b)
	}
	return r, nil
}

func runB() ([]result, error) {
	ps := primitives()
	results := make([]result, len(ps))
	for i, p := range ps {
		results[i] = result{name: p.name, ops: p.ops}
	}
	for iteration := -warmups; iteration < iterations; iteration++ {
		for offset := range ps {
			i := (iteration + warmups + offset) % len(ps)
			r, err := measureB(ps[i])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", ps[i].name, err)
			}
			if iteration >= 0 {
				results[i].rows = append(results[i].rows, r)
			}
		}
		fmt.Printf("6B iteration %d/%d complete (first %d discarded)\n", iteration+warmups+1, iterations+warmups, warmups)
	}
	return results, nil
}

func number(x float64) string { return strconv.FormatFloat(x, 'g', 17, 64) }

func writeCSV(path string, results []result, metrics []metric, studyB bool) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	header := []string{"row_type", "configuration", "iteration", "n", "warmup_iterations", "ops_per_iteration"}
	for _, m := range metrics {
		header = append(header, m.name, m.prefix+"_std", m.prefix+"_ci95")
	}
	if studyB {
		header = append(header, "max_1core_sign_ev_s_b1", "max_1core_sign_ev_s_b50")
	}
	if err := w.Write(header); err != nil {
		f.Close()
		return err
	}
	for _, r := range results {
		if len(r.rows) != iterations {
			f.Close()
			return fmt.Errorf("%s: expected ten iterations", r.name)
		}
		for i := 0; i <= len(r.rows); i++ {
			summary := i == len(r.rows)
			kind, it, n := "iteration", strconv.Itoa(i+1), "1"
			if summary {
				kind, it, n = "summary", "", strconv.Itoa(len(r.rows))
			}
			row := []string{kind, r.name, it, n, strconv.Itoa(warmups), strconv.Itoa(r.ops)}
			var signMean float64
			for _, m := range metrics {
				var value float64
				if summary {
					values := make([]float64, len(r.rows))
					for j := range values {
						values[j] = r.rows[j][m.name]
					}
					s := summarize(values)
					value = s.mean
					row = append(row, number(s.mean), number(s.std), number(s.ci))
				} else {
					value = r.rows[i][m.name]
					row = append(row, number(value), "", "")
				}
				if m.name == "sign_us_mean" {
					signMean = value
				}
			}
			if studyB {
				row = append(row, number(1e6/signMean), number(50e6/signMean))
			}
			if err := w.Write(row); err != nil {
				f.Close()
				return err
			}
		}
	}
	w.Flush()
	return errors.Join(w.Error(), f.Close())
}

type csvRow map[string]string

func readCSV(path string) ([]csvRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("empty CSV")
	}
	var rows []csvRow
	for _, record := range records[1:] {
		row := csvRow{}
		for i, name := range records[0] {
			row[name] = record[i]
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// Tables are rendered from CSV strings after closing and reopening the files.
func writeSummary(dir, metadata string) error {
	a, err := readCSV(filepath.Join(dir, aFile))
	if err != nil {
		return err
	}
	b, err := readCSV(filepath.Join(dir, bFile))
	if err != nil {
		return err
	}
	var out strings.Builder
	out.WriteString("# T06: same-testbed ablation and PQC primitives\n\n" + metadata + "\n\n")
	out.WriteString("Ten measured iterations after two discarded warmup iterations for every configuration/scheme. " +
		"Entries with uncertainty are **mean ± sample SD [95% CI lower, upper]**, computed across the ten iteration means using Student t (df=9, t=2.2621571627409915); CI columns in the CSV are half-widths. No outlier removal. Configurations rotate order each iteration.\n\n")
	out.WriteString("## 6A: 100 transactions × 50 events × 128 B\n\n" +
		"Each iteration uses fresh sender/sealer keys and fresh 6,400 B payloads shared across configurations. All PQC transactions use the actual hardened PQCTx, SignPQCTx and direct PQCSigner verification. " +
		"Full mode calls Sender; hash mode calls SenderWithPublicKey with a pre-resolved key (registry lookup, first-use key publication, and migration amortization excluded). ECDSA uses DynamicFeeTx and direct LondonSigner.Sender. Sender caches are bypassed. " +
		"Sequential and four-worker wall times include signing-hash computation, key decoding, sender checks and worker launch/join; their measurement order alternates.\n\n" +
		"Each seal timing averages 20 distinct synthetic headers, ten with a 1-second context and ten with a 3-second context. No block-period sleeping is included. " +
		"These contexts correspond to 5,000 and 1,666.67 events/s at full blocks; they are not measured network throughput. ML-DSA-44 uses PoA2's actual seal hash/extra codec. " +
		"Uniform ML-DSA-65 is a counterfactual PK||signature seal with the same PoA2 signing preimage (the production codec fixes ML-DSA-44). " +
		"Seal verification is uncached cryptographic verification against the known validator, not full consensus/state execution. Header TxHash is a synthetic commitment, not a transaction-trie root.\n\n" +
		"Transaction size is exact block-element RLP encoding, including the typed-transaction RLP string wrapper. " +
		"Wire KiB = (seal + 100 × average transaction bytes)/1024; bytes/event divides the same numerator by 5,000. " +
		"The requested annual_storage_gb_at_500evs column uses /2^30 (GiB/year), 365 days and 500 events/s. It models only transactions plus seals: other header fields, block-list prefixes, networking, receipts, indexes and database amplification are excluded.\n\n")
	table := func(rows []csvRow, labels, fields []string, uncertain map[string]string) error {
		out.WriteString("| Configuration/scheme | " + strings.Join(labels, " | ") + " |\n|---|" + strings.Repeat("---:|", len(fields)) + "\n")
		for _, row := range rows {
			if row["row_type"] != "summary" {
				continue
			}
			out.WriteString("| " + row["configuration"] + " |")
			for _, field := range fields {
				v, err := strconv.ParseFloat(row[field], 64)
				if err != nil {
					return err
				}
				if prefix, ok := uncertain[field]; ok {
					sd, err := strconv.ParseFloat(row[prefix+"_std"], 64)
					if err != nil {
						return err
					}
					ci, err := strconv.ParseFloat(row[prefix+"_ci95"], 64)
					if err != nil {
						return err
					}
					fmt.Fprintf(&out, " %.3f ± %.3f [%.3f, %.3f] |", v, sd, v-ci, v+ci)
				} else {
					fmt.Fprintf(&out, " %.3f |", v)
				}
			}
			out.WriteByte('\n')
		}
		out.WriteByte('\n')
		return nil
	}
	if err := table(a, []string{"Seal B", "Seal sign µs", "Seal verify µs", "100 tx sequential ms", "100 tx / 4 workers ms"},
		[]string{"header_seal_bytes", "seal_sign_us", "seal_verify_us", "block_tx_verify_ms", "block_tx_verify_par4_ms"},
		map[string]string{"seal_sign_us": "seal_sign_us", "seal_verify_us": "seal_verify_us", "block_tx_verify_ms": "block_tx_verify_ms", "block_tx_verify_par4_ms": "block_tx_verify_par4_ms"}); err != nil {
		return err
	}
	if err := table(a, []string{"Average RLP tx B", "Block wire KiB", "Wire B/event", "GiB/year at 500 events/s"},
		[]string{"avg_tx_bytes", "block_wire_kb", "wire_bytes_per_event", "annual_storage_gb_at_500evs"}, nil); err != nil {
		return err
	}
	out.WriteString("## 6B: primitive comparison on the same machine\n\n" +
		"Each iteration averages 200 keygens/signs/verifies for ECDSA, ML-DSA and Hybrid; 20 for SHA2-128f; 5 for SHA2-128s. " +
		"Fresh random 32-byte messages are prepared per signing operation outside timers. Keygen includes random key generation; signing/verification use the final fresh keypair of each iteration in memory. " +
		"ML-DSA and SLH-DSA use deterministic signing and empty context. Hybrid concatenates ECDSA(65 B)||ML-DSA-65 and requires both verifications. " +
		"ECDSA public keys are uncompressed (65 B), signatures include the recovery byte (65 B), and explicit-key verification checks the 64-byte r||s portion; this differs from 6A sender recovery. " +
		"6B uses upstream CIRCL v1.6.3 primitives; 6A uses the repository's serialized-key CAL adapters and hardened transaction validation, so timings across studies include different overheads.\n\n" +
		"ML-DSA-44/65/87 categories 2/3/5 follow [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final); SHA2-128f/128s category 1 follows [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). These schemes provide different security categories.\n\n")
	if err := table(b, []string{"PK B", "Signature B", "Keygen µs", "Sign µs", "Verify µs"},
		[]string{"pk_bytes", "sig_bytes", "keygen_us_mean", "sign_us_mean", "verify_us_mean"},
		map[string]string{"keygen_us_mean": "keygen_us", "sign_us_mean": "sign_us", "verify_us_mean": "verify_us"}); err != nil {
		return err
	}
	out.WriteString("Wire B/event = (110 + PK B + signature B + b × 128)/b. This is an envelope model, distinct from 6A's exact RLP sizes. " +
		"Single-core signing ceilings use 10^6/sign_us_mean and 50 × 10^6/sign_us_mean from the grand signing mean; they exclude batching latency and all other work.\n\n")
	if err := table(b, []string{"Wire B/ev b=1", "b=10", "b=50", "b=100", "Sign ev/s b=1", "b=50"},
		[]string{"wire_b1_bytes_per_ev", "wire_b10_bytes_per_ev", "wire_b50_bytes_per_ev", "wire_b100_bytes_per_ev", "max_1core_sign_ev_s_b1", "max_1core_sign_ev_s_b50"}, nil); err != nil {
		return err
	}
	out.WriteString("Source files: `" + aFile + "` (50 iteration + 5 summary rows) and `" + bFile + "` (70 iteration + 7 summary rows). " +
		"Tables above were generated by reopening these exact CSVs; full-precision numbers and SD/CI for size metrics are retained there.\n")
	return os.WriteFile(filepath.Join(dir, "T06_SUMMARY.md"), []byte(out.String()), 0644)
}

func run(dir string) error {
	start := time.Now()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	a, err := runA()
	if err != nil {
		return err
	}
	if err := writeCSV(filepath.Join(dir, aFile), a, aMetrics, false); err != nil {
		return err
	}
	b, err := runB()
	if err != nil {
		return err
	}
	if err := writeCSV(filepath.Join(dir, bFile), b, bMetrics, true); err != nil {
		return err
	}
	var build string
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if strings.HasPrefix(setting.Key, "vcs.") || setting.Key == "CGO_ENABLED" || setting.Key == "GOAMD64" {
				build += " " + setting.Key + "=" + setting.Value
			}
		}
	}
	metadata := fmt.Sprintf("Generated UTC: %s. Host: %s/%s; %s; logical CPUs=%d; GOMAXPROCS=%d. CPU identifier: %s. Build:%s. Timer: %s. Measurement runtime: %.3f s (compilation excluded).",
		start.UTC().Format(time.RFC3339), runtime.GOOS, runtime.GOARCH, runtime.Version(), runtime.NumCPU(), runtime.GOMAXPROCS(0), os.Getenv("PROCESSOR_IDENTIFIER"), build, clockName, time.Since(start).Seconds())
	if err := writeSummary(dir, metadata); err != nil {
		return err
	}
	fmt.Printf("Wrote %s, %s and T06_SUMMARY.md in %s (%.3f s)\n", aFile, bFile, dir, time.Since(start).Seconds())
	return nil
}

func main() {
	dir := flag.String("out-dir", "experiments/ablation_sota", "directory for the two raw CSVs and generated Markdown summary")
	flag.Parse()
	if err := run(*dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
