package types

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
)

var testChainID = big.NewInt(900520900520)

func TestHybridTxPublicKeySubstitution(t *testing.T) {
	tx, ecKey, mlKey := newTestHybridTx(t)
	signer := MakeHybridSigner(testChainID)
	signed, err := SignHybridTx(tx, signer, ecKey, mlKey)
	if err != nil {
		t.Fatal(err)
	}
	roguePub, rogueKey, err := pqc.Default.DSAKeyGen(pqc.TierStandard)
	if err != nil {
		t.Fatal(err)
	}
	// The v1 attack re-signs the authentic payload hash under a substituted key,
	// retaining the victim's ECDSA signature. The new hash binds that key.
	hash := signer.Hash(signed)
	rogueSig, err := pqc.Default.DSASign(pqc.TierStandard, rogueKey, hash.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	cpy := signed.inner.copy().(*HybridTx)
	cpy.PublicKey, cpy.PQCSig = roguePub, rogueSig
	tampered := NewTx(cpy)
	if signer.Hash(tampered) == hash {
		t.Fatal("signing hash did not bind the public key")
	}
	if _, err := signer.Sender(tampered); !errors.Is(err, ErrHybridMLDSAFail) {
		t.Fatalf("substitution: got %v, want ML-DSA verification failure", err)
	}
	// Re-signing the *new* hash can pass ML-DSA, but ECDSA then recovers a
	// different address: it cannot authorize spending from the victim account.
	newHash := signer.Hash(tampered)
	cpy.PQCSig, err = pqc.Default.DSASign(pqc.TierStandard, rogueKey, newHash.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	victim, err := signer.Sender(signed)
	if err != nil {
		t.Fatal(err)
	}
	if sender, err := signer.Sender(NewTx(cpy)); err == nil && sender == victim {
		t.Fatal("substituted key still authorized the victim account")
	}
}

func TestPQCTxPublicKeyReference(t *testing.T) {
	tx, key := newTestPQCTx(t)
	signer := MakePQCSigner(testChainID)
	pub, err := pqc.Default.DSAPublicFromSecret(pqc.TierStandard, key)
	if err != nil {
		t.Fatal(err)
	}
	inner := tx.inner.copy().(*PQCTx)
	inner.PubKeyMode = PubKeyModeHash
	inner.PublicKey = crypto.Keccak256(pub)
	signed, err := SignPQCTx(NewTx(inner), signer, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.PQCPublicKey(), inner.PublicKey) {
		t.Fatal("hash reference replaced with full key")
	}
	if _, err := signer.SenderWithPublicKey(signed, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sender(signed); err == nil {
		t.Fatal("hash mode verified without resolving the full key")
	}
	cpy := signed.inner.copy().(*PQCTx)
	cpy.PublicKey[0] ^= 1
	if signer.Hash(NewTx(cpy)) == signer.Hash(signed) {
		t.Fatal("signing hash did not bind pkRef")
	}
	if _, err := signer.SenderWithPublicKey(NewTx(cpy), pub); err == nil {
		t.Fatal("tampered pkRef accepted")
	}
	if _, err := SignPQCTx(NewTx(cpy), signer, key); err == nil {
		t.Fatal("signed a hash reference for a different key")
	}
	cpy.PubKeyMode = 2
	if _, err := SignPQCTx(NewTx(cpy), signer, key); err == nil {
		t.Fatal("signed an unknown public key mode")
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

func newTestPQCTx(t *testing.T) (*Transaction, []byte) {
	t.Helper()
	_, secKey, err := pqc.Default.DSAKeyGen(pqc.TierStandard)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	inner := &PQCTx{
		ChainID:    new(big.Int).Set(testChainID),
		Nonce:      1,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		To:         func() *common.Address { a := common.HexToAddress("0xdead"); return &a }(),
		Value:      big.NewInt(1e18),
		Data:       nil,
		DSAProfile: pqc.ProfileStandard,
		PubKeyMode: PubKeyModeFull,
	}
	return NewTx(inner), secKey
}

func newTestHybridTx(t *testing.T) (*Transaction, []byte, []byte) {
	t.Helper()
	ecPriv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ecKey := crypto.FromECDSA(ecPriv)

	_, mlKey, err := pqc.Default.DSAKeyGen(pqc.TierStandard)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	inner := &HybridTx{
		ChainID:    new(big.Int).Set(testChainID),
		Nonce:      1,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		To:         func() *common.Address { a := common.HexToAddress("0xbeef"); return &a }(),
		Value:      big.NewInt(1e18),
		DSAProfile: pqc.ProfileStandard,
		V:          new(big.Int),
		R:          new(big.Int),
		S:          new(big.Int),
	}
	return NewTx(inner), ecKey, mlKey
}

// ── PQCTx tests ───────────────────────────────────────────────────────────────

func TestPQCTxSignVerify(t *testing.T) {
	signer := MakePQCSigner(testChainID)
	tx, secKey := newTestPQCTx(t)

	signed, err := SignPQCTx(tx, signer, secKey)
	if err != nil {
		t.Fatalf("SignPQCTx: %v", err)
	}

	sender, err := signer.Sender(signed)
	if err != nil {
		t.Fatalf("Sender: %v", err)
	}
	if (sender == common.Address{}) {
		t.Fatal("recovered zero address")
	}

	// Same key → same address
	pub, _ := pqc.Default.DSAPublicFromSecret(pqc.TierStandard, secKey)
	expected := pqc.PubkeyToAddress(pub)
	if sender != expected {
		t.Fatalf("sender mismatch: got %s want %s", sender.Hex(), expected.Hex())
	}
}

func TestPQCTxWrongChainID(t *testing.T) {
	signer := MakePQCSigner(testChainID)
	wrongSigner := MakePQCSigner(big.NewInt(1))

	tx, secKey := newTestPQCTx(t)
	signed, _ := SignPQCTx(tx, signer, secKey)

	_, err := wrongSigner.Sender(signed)
	if err == nil {
		t.Fatal("expected chain ID mismatch error")
	}
}

func TestPQCTxTamperedMessage(t *testing.T) {
	signer := MakePQCSigner(testChainID)
	tx, secKey := newTestPQCTx(t)
	signed, _ := SignPQCTx(tx, signer, secKey)

	// Tamper the value field
	inner := signed.inner.(*PQCTx)
	cpy := inner.copy().(*PQCTx)
	cpy.Value = new(big.Int).Mul(big.NewInt(999), new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)) // changed!
	tampered := NewTx(cpy)

	_, err := signer.Sender(tampered)
	if err == nil {
		t.Fatal("expected signature verification failure on tampered tx")
	}
}

// ── RLP encode/decode round-trip ──────────────────────────────────────────────

func TestPQCTxRLPRoundTrip(t *testing.T) {
	signer := MakePQCSigner(testChainID)
	tx, secKey := newTestPQCTx(t)
	signed, _ := SignPQCTx(tx, signer, secKey)

	// Encode
	var buf bytes.Buffer
	if err := signed.inner.encode(&buf); err != nil {
		t.Fatalf("encode: %v", err)
	}

	// Decode
	decoded := new(PQCTx)
	if err := decoded.decode(buf.Bytes()); err != nil {
		t.Fatalf("decode: %v", err)
	}

	orig := signed.inner.(*PQCTx)
	if !bytes.Equal(orig.Signature, decoded.Signature) {
		t.Fatal("signature mismatch after RLP round-trip")
	}
	if !bytes.Equal(orig.PublicKey, decoded.PublicKey) {
		t.Fatal("public key mismatch after RLP round-trip")
	}
	if orig.Nonce != decoded.Nonce {
		t.Fatalf("nonce mismatch: %d != %d", orig.Nonce, decoded.Nonce)
	}
}

func TestHybridTxRLPRoundTrip(t *testing.T) {
	signer := MakeHybridSigner(testChainID)
	tx, ecKey, mlKey := newTestHybridTx(t)
	signed, _ := SignHybridTx(tx, signer, ecKey, mlKey)

	var buf bytes.Buffer
	if err := signed.inner.encode(&buf); err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoded := new(HybridTx)
	if err := decoded.decode(buf.Bytes()); err != nil {
		t.Fatalf("decode: %v", err)
	}

	orig := signed.inner.(*HybridTx)
	if !bytes.Equal(orig.PQCSig, decoded.PQCSig) {
		t.Fatal("PQCSig mismatch after RLP round-trip")
	}
}

// ── HybridTx tests ────────────────────────────────────────────────────────────

func TestHybridTxSignVerify(t *testing.T) {
	signer := MakeHybridSigner(testChainID)
	tx, ecKey, mlKey := newTestHybridTx(t)

	signed, err := SignHybridTx(tx, signer, ecKey, mlKey)
	if err != nil {
		t.Fatalf("SignHybridTx: %v", err)
	}

	sender, err := signer.Sender(signed)
	if err != nil {
		t.Fatalf("Sender: %v", err)
	}
	if (sender == common.Address{}) {
		t.Fatal("recovered zero address")
	}
}

func TestHybridTxMLDSATamper(t *testing.T) {
	signer := MakeHybridSigner(testChainID)
	tx, ecKey, mlKey := newTestHybridTx(t)
	signed, _ := SignHybridTx(tx, signer, ecKey, mlKey)

	inner := signed.inner.(*HybridTx)
	cpy := inner.copy().(*HybridTx)
	// Flip one byte in ML-DSA signature
	if len(cpy.PQCSig) > 0 {
		cpy.PQCSig[0] ^= 0xFF
	}
	tampered := NewTx(cpy)

	_, err := signer.Sender(tampered)
	if err == nil {
		t.Fatal("expected ML-DSA verification failure")
	}
}

// ── Batch verification ────────────────────────────────────────────────────────

func TestBatchVerifyPQCTx(t *testing.T) {
	signer := MakePQCSigner(testChainID)
	const n = 10
	txs := make([]*Transaction, n)
	for i := range txs {
		raw, secKey := newTestPQCTx(t)
		signed, err := SignPQCTx(raw, signer, secKey)
		if err != nil {
			t.Fatalf("tx %d sign: %v", i, err)
		}
		txs[i] = signed
	}

	results := BatchVerifyPQCTx(txs, signer, 4)
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("batch tx %d: %v", i, r.Err)
		}
		if (r.Sender == common.Address{}) {
			t.Errorf("batch tx %d: zero sender", i)
		}
	}
}

func TestBatchVerifyRejectsInvalid(t *testing.T) {
	signer := MakePQCSigner(testChainID)

	// Valid tx
	raw, secKey := newTestPQCTx(t)
	valid, _ := SignPQCTx(raw, signer, secKey)

	// Invalid tx: empty signature
	invalid := NewTx(&PQCTx{
		ChainID:    new(big.Int).Set(testChainID),
		Nonce:      1,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		Value:      big.NewInt(0),
		DSAProfile: pqc.ProfileStandard,
		PublicKey:  make([]byte, pqc.DSAProfiles[pqc.ProfileStandard].PublicKeySize),
		Signature:  make([]byte, pqc.DSAProfiles[pqc.ProfileStandard].SignatureSize),
	})

	results := BatchVerifyPQCTx([]*Transaction{valid, invalid}, signer, 2)
	if results[0].Err != nil {
		t.Errorf("valid tx should pass: %v", results[0].Err)
	}
	if results[1].Err == nil {
		t.Error("invalid tx should fail")
	}
}

// ── Benchmarks ────────────────────────────────────────────────────────────────

func BenchmarkPQCTxSign(b *testing.B) {
	signer := MakePQCSigner(testChainID)
	_, secKey, _ := pqc.Default.DSAKeyGen(pqc.TierStandard)
	inner := &PQCTx{
		ChainID:    new(big.Int).Set(testChainID),
		Nonce:      1,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		Value:      big.NewInt(0),
		DSAProfile: pqc.ProfileStandard,
		PubKeyMode: PubKeyModeFull,
	}
	tx := NewTx(inner)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		SignPQCTx(tx, signer, secKey) //nolint
	}
}

func BenchmarkPQCTxVerify(b *testing.B) {
	signer := MakePQCSigner(testChainID)
	inner := &PQCTx{
		ChainID:    new(big.Int).Set(testChainID),
		Nonce:      1,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		Value:      big.NewInt(0),
		DSAProfile: pqc.ProfileStandard,
		PubKeyMode: PubKeyModeFull,
	}
	_, secKey, _ := pqc.Default.DSAKeyGen(pqc.TierStandard)
	signed, _ := SignPQCTx(NewTx(inner), signer, secKey)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		signer.Sender(signed) //nolint
	}
}
