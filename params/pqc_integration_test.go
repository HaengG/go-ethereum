// Package params — PQC integration tests.
//
// These tests exercise the full PQC stack end-to-end from a single package:
//  1. Fork phase determination (params.PQCPhase / IsTxTypeAllowed)
//  2. TX signing: PQCTx (0x05) and HybridTx (0x06)
//  3. PoA² PQC consensus sealing (ML-DSA Seal / verifySeal)
//  4. P2P PQC session (ML-KEM handshake + ML-DSA node auth)
//
// No Docker or live nodes are required; all tests run in-process.
package params_test

import (
	"bytes"
	"math/big"
	"net"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/poa2"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	pqcpkg "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/params"
)

// ── Phase determination ────────────────────────────────────────────────────

func TestPQCPhaseNilConfig(t *testing.T) {
	if params.PQCPhase(nil, big.NewInt(999)) != params.PQCPhase0 {
		t.Fatal("nil config must return Phase0")
	}
}

func TestPQCPhaseForkSchedule(t *testing.T) {
	cfg := &params.PQCConfig{
		HybridForkBlock:      big.NewInt(100),
		MandatoryHybridBlock: big.NewInt(200),
		PQCOnlyForkBlock:     big.NewInt(300),
	}
	cases := []struct {
		block int64
		want  int
	}{
		{0, params.PQCPhase0},
		{99, params.PQCPhase0},
		{100, params.PQCPhase1},
		{199, params.PQCPhase1},
		{200, params.PQCPhase2},
		{299, params.PQCPhase2},
		{300, params.PQCPhase3},
		{9999, params.PQCPhase3},
	}
	for _, c := range cases {
		got := params.PQCPhase(cfg, big.NewInt(c.block))
		if got != c.want {
			t.Errorf("block %d: got phase %d, want %d", c.block, got, c.want)
		}
	}
}

// ── TX type gating ─────────────────────────────────────────────────────────

func TestIsTxTypeAllowed(t *testing.T) {
	for typ := 0; typ <= 255; typ++ {
		if got := params.IsTxTypeAllowed(params.PQCPhase1, byte(typ)); got != (typ <= types.HybridTxType) {
			t.Fatalf("phase 1 txType 0x%02x: got %t", typ, got)
		}
	}
	const (
		legacy  = byte(0x00)
		eip2930 = byte(0x01)
		eip1559 = byte(0x02)
		pqcTx   = byte(0x05)
		hybrid  = byte(0x06)
	)
	type row struct {
		phase   int
		txType  byte
		allowed bool
	}
	rows := []row{
		// Phase 0: legacy only
		{params.PQCPhase0, legacy, true},
		{params.PQCPhase0, eip2930, true},
		{params.PQCPhase0, eip1559, true},
		{params.PQCPhase0, pqcTx, false},
		{params.PQCPhase0, hybrid, false},
		// Phase 1: everything accepted
		{params.PQCPhase1, legacy, true},
		{params.PQCPhase1, pqcTx, true},
		{params.PQCPhase1, hybrid, true},
		// Phase 2: HybridTx + PQCTx only
		{params.PQCPhase2, legacy, false},
		{params.PQCPhase2, eip1559, false},
		{params.PQCPhase2, pqcTx, true},
		{params.PQCPhase2, hybrid, true},
		// Phase 3: PQCTx only
		{params.PQCPhase3, legacy, false},
		{params.PQCPhase3, hybrid, false},
		{params.PQCPhase3, pqcTx, true},
	}
	for _, r := range rows {
		got := params.IsTxTypeAllowed(r.phase, r.txType)
		if got != r.allowed {
			t.Errorf("phase %d txType 0x%02x: got %v, want %v", r.phase, r.txType, got, r.allowed)
		}
	}
}

// ── PQC TX: sign → verify ──────────────────────────────────────────────────

var testChain = big.NewInt(900520900520)

func TestIntegrationPQCTxRoundTrip(t *testing.T) {
	signer := types.MakePQCSigner(testChain)

	_, secKey, err := pqcpkg.Default.DSAKeyGen(pqcpkg.TierStandard)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	to := common.HexToAddress("0xdead")
	inner := &types.PQCTx{
		ChainID:    new(big.Int).Set(testChain),
		Nonce:      42,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		To:         &to,
		Value:      big.NewInt(1e18),
		DSAProfile: pqcpkg.ProfileStandard,
		PubKeyMode: types.PubKeyModeFull,
	}
	tx := types.NewTx(inner)

	signed, err := types.SignPQCTx(tx, signer, secKey)
	if err != nil {
		t.Fatalf("SignPQCTx: %v", err)
	}
	addr, err := signer.Sender(signed)
	if err != nil {
		t.Fatalf("Sender: %v", err)
	}
	if addr == (common.Address{}) {
		t.Fatal("recovered zero address")
	}
}

func TestIntegrationHybridTxRoundTrip(t *testing.T) {
	signer := types.MakeHybridSigner(testChain)

	from, ecKey, mlKey := makeHybridKeys(t)
	to := common.HexToAddress("0xbeef")
	inner := &types.HybridTx{
		ChainID:    new(big.Int).Set(testChain),
		Nonce:      7,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        50000,
		To:         &to,
		Value:      big.NewInt(0),
		DSAProfile: pqcpkg.ProfileStandard,
		V:          new(big.Int),
		R:          new(big.Int),
		S:          new(big.Int),
	}
	tx := types.NewTx(inner)
	signed, err := types.SignHybridTx(tx, signer, ecKey, mlKey)
	if err != nil {
		t.Fatalf("SignHybridTx: %v", err)
	}
	addr, err := signer.Sender(signed)
	if err != nil {
		t.Fatalf("Sender: %v", err)
	}
	if addr != from {
		t.Fatalf("address mismatch: got %s, want %s", addr.Hex(), from.Hex())
	}
}

func makeHybridKeys(t *testing.T) (common.Address, []byte, []byte) {
	t.Helper()
	ecPriv := makeECDSAKey(t)
	_, mlKey, err := pqcpkg.Default.DSAKeyGen(pqcpkg.TierStandard)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	addr := ecdsaAddr(t, ecPriv)
	return addr, ecPriv, mlKey
}

// makeECDSAKey returns a 32-byte ECDSA private key scalar and the derived address.
func makeECDSAKey(t *testing.T) []byte {
	t.Helper()
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return crypto.FromECDSA(priv)
}

func ecdsaAddr(t *testing.T, ecKey []byte) common.Address {
	t.Helper()
	priv, err := crypto.ToECDSA(ecKey)
	if err != nil {
		t.Fatalf("ToECDSA: %v", err)
	}
	return crypto.PubkeyToAddress(priv.PublicKey)
}

// ── PoA² PQC sealing pipeline ──────────────────────────────────────────────

func TestIntegrationPoA2PQCSealVerify(t *testing.T) {
	cfg := &params.PoA2Config{Period: 1, Epoch: 30000, InactivityThreshold: 10}
	eng := poa2.New(cfg, nil)

	_, secKey, err := pqcpkg.Default.DSAKeyGen(pqcpkg.TierConsensus)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	if err := eng.AuthorizeMLDSA(secKey, nil); err != nil {
		t.Fatalf("AuthorizeMLDSA: %v", err)
	}

	// Derive the validator address from the key.
	pubKey, err := pqcpkg.Default.DSAPublicFromSecret(pqcpkg.TierConsensus, secKey)
	if err != nil {
		t.Fatalf("DSAPublicFromSecret: %v", err)
	}
	validatorAddr := pqcpkg.PubkeyToAddress(pubKey)

	// Build a PQC-sealed header directly.
	vanity := make([]byte, 32) // extraVanity
	extra := poa2.EncodeNonEpochExtraPQC(vanity)

	header := &types.Header{
		Number:     big.NewInt(1),
		Difficulty: big.NewInt(2), // diffInTurn
		Extra:      extra,
		GasLimit:   8_000_000,
	}

	sealHash := poa2.PQCSealHash(header)
	sig, err := pqcpkg.Default.DSASign(pqcpkg.TierConsensus, secKey, sealHash.Bytes())
	if err != nil {
		t.Fatalf("DSASign: %v", err)
	}
	sealed, err := poa2.SealIntoPQCExtra(extra, pubKey, sig)
	if err != nil {
		t.Fatalf("SealIntoPQCExtra: %v", err)
	}
	header.Extra = sealed

	// Author() must return the validator address.
	author, err := eng.Author(header)
	if err != nil {
		t.Fatalf("Author: %v", err)
	}
	if author != validatorAddr {
		t.Fatalf("Author: got %s, want %s", author.Hex(), validatorAddr.Hex())
	}
}

// ── P2P PQC session pipeline ───────────────────────────────────────────────

func TestIntegrationP2PPQCSession(t *testing.T) {
	initKey, err := p2p.GeneratePQCNodeKey()
	if err != nil {
		t.Fatalf("GeneratePQCNodeKey (init): %v", err)
	}
	respKey, err := p2p.GeneratePQCNodeKey()
	if err != nil {
		t.Fatalf("GeneratePQCNodeKey (resp): %v", err)
	}

	initConn, respConn := net.Pipe()
	defer initConn.Close()
	defer respConn.Close()

	type result struct {
		res *p2p.PQCSessionResult
		err error
	}
	initCh := make(chan result, 1)
	respCh := make(chan result, 1)

	go func() {
		res, err := p2p.RunPQCHandshakeBound(initConn, initKey, true, nil, hashPtr(respKey.DSAPubKeyHash()), []byte("integration pair"))
		initCh <- result{res, err}
	}()
	go func() {
		res, err := p2p.RunPQCHandshakeBound(respConn, respKey, false, nil, nil, []byte("integration pair"))
		respCh <- result{res, err}
	}()

	ir := <-initCh
	rr := <-respCh

	if ir.err != nil {
		t.Fatalf("initiator: %v", ir.err)
	}
	if rr.err != nil {
		t.Fatalf("responder: %v", rr.err)
	}

	// Both sides must derive the same session secret.
	if !bytes.Equal(ir.res.SharedSecret, rr.res.SharedSecret) {
		t.Fatal("session secrets do not match")
	}
	// Verify mutual authentication.
	if !ir.res.Verified || !rr.res.Verified {
		t.Fatal("mutual authentication failed")
	}
	// Correct remote identity.
	wantInitAddr := pqcpkg.PubkeyToAddress(initKey.DSAPubKey)
	if rr.res.RemoteDSAAddr != wantInitAddr {
		t.Fatalf("responder sees wrong initiator addr: got %s want %s",
			rr.res.RemoteDSAAddr.Hex(), wantInitAddr.Hex())
	}
}

// ── Full-stack smoke test ──────────────────────────────────────────────────

// TestIntegrationFullPQCPipeline exercises the entire Phase 1→4 stack in a
// single test scenario: fork phase detection, PQC TX signing, PoA² consensus
// sealing, and P2P session establishment all use consistent ML-DSA/ML-KEM keys.
func TestIntegrationFullPQCPipeline(t *testing.T) {
	// 1. Chain config with fork schedule.
	pqcCfg := &params.PQCConfig{
		ConsensusDSAProfile:  "PC-DSA-Consensus",
		TxDSAProfile:         "PC-DSA-Standard",
		KEMProfile:           "PC-KEM-Session",
		HybridForkBlock:      big.NewInt(100),
		MandatoryHybridBlock: big.NewInt(500),
		PQCOnlyForkBlock:     big.NewInt(1000),
		EpochLength:          30000,
	}

	// Verify phase transitions.
	if p := params.PQCPhase(pqcCfg, big.NewInt(50)); p != params.PQCPhase0 {
		t.Errorf("block 50: want Phase0, got %d", p)
	}
	if p := params.PQCPhase(pqcCfg, big.NewInt(100)); p != params.PQCPhase1 {
		t.Errorf("block 100: want Phase1, got %d", p)
	}
	if p := params.PQCPhase(pqcCfg, big.NewInt(500)); p != params.PQCPhase2 {
		t.Errorf("block 500: want Phase2, got %d", p)
	}
	if p := params.PQCPhase(pqcCfg, big.NewInt(1000)); p != params.PQCPhase3 {
		t.Errorf("block 1000: want Phase3, got %d", p)
	}

	// 2. TX signing with PQCTx (Phase 3 — PQC only).
	txSigner := types.MakePQCSigner(testChain)
	_, txSecKey, err := pqcpkg.Default.DSAKeyGen(pqcpkg.TierStandard)
	if err != nil {
		t.Fatalf("DSAKeyGen (tx): %v", err)
	}
	to := common.HexToAddress("0xcafe")
	raw := types.NewTx(&types.PQCTx{
		ChainID:    new(big.Int).Set(testChain),
		Nonce:      1,
		GasTipCap:  big.NewInt(1e9),
		GasFeeCap:  big.NewInt(20e9),
		Gas:        21000,
		To:         &to,
		Value:      big.NewInt(1),
		DSAProfile: pqcpkg.ProfileStandard,
		PubKeyMode: types.PubKeyModeFull,
	})
	signedTx, err := types.SignPQCTx(raw, txSigner, txSecKey)
	if err != nil {
		t.Fatalf("SignPQCTx: %v", err)
	}
	if _, err := txSigner.Sender(signedTx); err != nil {
		t.Fatalf("Sender: %v", err)
	}

	// 3. PoA² PQC sealing.
	poaCfg := &params.PoA2Config{Period: 1, Epoch: 30000, InactivityThreshold: 10}
	eng := poa2.New(poaCfg, nil)
	_, consensusSecKey, err := pqcpkg.Default.DSAKeyGen(pqcpkg.TierConsensus)
	if err != nil {
		t.Fatalf("DSAKeyGen (consensus): %v", err)
	}
	if err := eng.AuthorizeMLDSA(consensusSecKey, nil); err != nil {
		t.Fatalf("AuthorizeMLDSA: %v", err)
	}
	consensusPub, _ := pqcpkg.Default.DSAPublicFromSecret(pqcpkg.TierConsensus, consensusSecKey)
	validatorAddr := pqcpkg.PubkeyToAddress(consensusPub)

	vanity := make([]byte, 32)
	extra := poa2.EncodeNonEpochExtraPQC(vanity)
	hdr := &types.Header{
		Number:     big.NewInt(1000),
		Difficulty: big.NewInt(2),
		Extra:      extra,
		GasLimit:   8_000_000,
	}
	sealHash := poa2.PQCSealHash(hdr)
	cSig, _ := pqcpkg.Default.DSASign(pqcpkg.TierConsensus, consensusSecKey, sealHash.Bytes())
	sealed, _ := poa2.SealIntoPQCExtra(extra, consensusPub, cSig)
	hdr.Extra = sealed

	author, err := eng.Author(hdr)
	if err != nil {
		t.Fatalf("Author: %v", err)
	}
	if author != validatorAddr {
		t.Fatalf("consensus author mismatch")
	}

	// 4. P2P PQC session.
	nodeKey, err := p2p.GeneratePQCNodeKey()
	if err != nil {
		t.Fatalf("GeneratePQCNodeKey: %v", err)
	}
	peerKey, err := p2p.GeneratePQCNodeKey()
	if err != nil {
		t.Fatalf("GeneratePQCNodeKey (peer): %v", err)
	}

	localConn, remoteConn := net.Pipe()
	defer localConn.Close()
	defer remoteConn.Close()

	type sess struct {
		res *p2p.PQCSessionResult
		err error
	}
	ch1 := make(chan sess, 1)
	ch2 := make(chan sess, 1)
	go func() {
		r, e := p2p.RunPQCHandshakeBound(localConn, nodeKey, true, nil, hashPtr(peerKey.DSAPubKeyHash()), []byte("integration pair"))
		ch1 <- sess{r, e}
	}()
	go func() {
		r, e := p2p.RunPQCHandshakeBound(remoteConn, peerKey, false, nil, nil, []byte("integration pair"))
		ch2 <- sess{r, e}
	}()
	s1 := <-ch1
	s2 := <-ch2
	if s1.err != nil || s2.err != nil {
		t.Fatalf("P2P session error: initiator=%v responder=%v", s1.err, s2.err)
	}
	if !bytes.Equal(s1.res.SharedSecret, s2.res.SharedSecret) {
		t.Fatal("P2P session secrets do not match")
	}
	if !s1.res.Verified || !s2.res.Verified {
		t.Fatal("P2P session: mutual authentication failed")
	}

	t.Logf("Full PQC pipeline OK: txAddr=%s, consensusValidator=%s, p2pSecret=%x…",
		signedTx.Hash().Hex()[:10], validatorAddr.Hex()[:10], s1.res.SharedSecret[:4])
}

func hashPtr(hash common.Hash) *common.Hash { return &hash }
