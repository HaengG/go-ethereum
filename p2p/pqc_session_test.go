package p2p

import (
	"bytes"
	"net"
	"testing"

	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/p2p/enr"
)

// ── helpers ────────────────────────────────────────────────────────────────

// runHandshakePair runs a PQC handshake over net.Pipe() and returns both results.
func runHandshakePair(t *testing.T, initKey, respKey *PQCNodeKey) (*PQCSessionResult, *PQCSessionResult) {
	t.Helper()
	initConn, respConn := net.Pipe()
	t.Cleanup(func() { initConn.Close(); respConn.Close() })

	type result struct {
		res *PQCSessionResult
		err error
	}
	initCh := make(chan result, 1)
	respCh := make(chan result, 1)

	go func() {
		res, err := RunPQCHandshake(initConn, initKey, true, nil)
		initCh <- result{res, err}
	}()
	go func() {
		res, err := RunPQCHandshake(respConn, respKey, false, nil)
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
	return ir.res, rr.res
}

// ── PQCNodeKey ─────────────────────────────────────────────────────────────

func TestGeneratePQCNodeKey(t *testing.T) {
	k, err := GeneratePQCNodeKey()
	if err != nil {
		t.Fatalf("GeneratePQCNodeKey: %v", err)
	}
	if len(k.DSASecKey) == 0 || len(k.DSAPubKey) == 0 {
		t.Fatal("DSA keys must not be empty")
	}
	if len(k.KEMdk) == 0 || len(k.KEMek) == 0 {
		t.Fatal("KEM keys must not be empty")
	}

	// DSAPubKeyHash should match manual computation.
	got := k.DSAPubKeyHash()
	want := pqc.PubkeyHash(k.DSAPubKey)
	if got != want {
		t.Fatal("DSAPubKeyHash mismatch")
	}
}

// ── ENR entries ────────────────────────────────────────────────────────────

func TestENRPCDSAPK(t *testing.T) {
	k, err := GeneratePQCNodeKey()
	if err != nil {
		t.Fatalf("GeneratePQCNodeKey: %v", err)
	}
	hashVal := k.DSAPubKeyHash()

	var hash [32]byte
	copy(hash[:], hashVal[:])
	entry := enr.PCDSAPK(hash)
	if entry.ENRKey() != "pc-dsa-pk" {
		t.Fatalf("wrong ENR key: %q", entry.ENRKey())
	}

	// Round-trip: encode → decode
	enc := new(bytes.Buffer)
	if err := entry.EncodeRLP(enc); err != nil {
		t.Fatalf("EncodeRLP: %v", err)
	}
	// Check encoded length is reasonable (32 bytes + RLP overhead ≤ 34 bytes).
	if enc.Len() > 34 {
		t.Fatalf("encoded size too large: %d", enc.Len())
	}
}

func TestENRPCKEMVersion(t *testing.T) {
	v := enr.PCKEMVersion("PC-KEM-Session")
	if v.ENRKey() != "pc-kem-v" {
		t.Fatalf("wrong ENR key: %q", v.ENRKey())
	}
}

// ── Handshake: shared secret symmetry ─────────────────────────────────────

func TestPQCHandshakeSharedSecret(t *testing.T) {
	initKey, _ := GeneratePQCNodeKey()
	respKey, _ := GeneratePQCNodeKey()

	initRes, respRes := runHandshakePair(t, initKey, respKey)

	if !bytes.Equal(initRes.SharedSecret, respRes.SharedSecret) {
		t.Fatal("initiator and responder derived different shared secrets")
	}
	if len(initRes.SharedSecret) != 32 {
		t.Fatalf("shared secret length: got %d want 32", len(initRes.SharedSecret))
	}
}

// ── Handshake: cross-authentication ───────────────────────────────────────

func TestPQCHandshakeCrossAuth(t *testing.T) {
	initKey, _ := GeneratePQCNodeKey()
	respKey, _ := GeneratePQCNodeKey()

	initRes, respRes := runHandshakePair(t, initKey, respKey)

	// Initiator sees responder's pubkey and vice-versa.
	if !bytes.Equal(initRes.RemoteDSAPub, respKey.DSAPubKey) {
		t.Fatal("initiator received wrong remote DSA pubkey")
	}
	if !bytes.Equal(respRes.RemoteDSAPub, initKey.DSAPubKey) {
		t.Fatal("responder received wrong remote DSA pubkey")
	}

	// Address derivation must be consistent.
	wantInitAddr := pqc.PubkeyToAddress(initKey.DSAPubKey)
	if respRes.RemoteDSAAddr != wantInitAddr {
		t.Fatalf("responder: remote addr mismatch: got %s want %s",
			respRes.RemoteDSAAddr.Hex(), wantInitAddr.Hex())
	}

	wantRespAddr := pqc.PubkeyToAddress(respKey.DSAPubKey)
	if initRes.RemoteDSAAddr != wantRespAddr {
		t.Fatalf("initiator: remote addr mismatch: got %s want %s",
			initRes.RemoteDSAAddr.Hex(), wantRespAddr.Hex())
	}
}

// ── Handshake: verification flags ─────────────────────────────────────────

func TestPQCHandshakeVerified(t *testing.T) {
	initKey, _ := GeneratePQCNodeKey()
	respKey, _ := GeneratePQCNodeKey()
	initRes, respRes := runHandshakePair(t, initKey, respKey)

	if !initRes.Verified {
		t.Fatal("initiator: responder signature should be verified")
	}
	if !respRes.Verified {
		t.Fatal("responder: initiator signature should be verified")
	}
}

// ── Handshake: different nonces → different secrets ───────────────────────

func TestPQCHandshakeUniqueSessions(t *testing.T) {
	initKey, _ := GeneratePQCNodeKey()
	respKey, _ := GeneratePQCNodeKey()

	res1, _ := runHandshakePair(t, initKey, respKey)
	res2, _ := runHandshakePair(t, initKey, respKey)

	if bytes.Equal(res1.SharedSecret, res2.SharedSecret) {
		t.Fatal("two separate handshakes produced the same shared secret")
	}
}

// ── Framing: message too large ─────────────────────────────────────────────

func TestPQCHandshakeTruncated(t *testing.T) {
	initKey, _ := GeneratePQCNodeKey()

	// Write only the length prefix with no body.
	r, w := net.Pipe()
	t.Cleanup(func() { r.Close(); w.Close() })

	go func() {
		// Write a 4-byte length but nothing else, then close.
		w.Write([]byte{0x00, 0x00, 0x01, 0x00})
		w.Close()
	}()

	_, err := RunPQCHandshake(r, initKey, false, nil)
	if err == nil {
		t.Fatal("expected error on truncated message")
	}
}

// ── Signed message binding ─────────────────────────────────────────────────

func TestInitSignInputUnique(t *testing.T) {
	kemEk1 := make([]byte, 16)
	kemEk2 := make([]byte, 16)
	kemEk2[0] = 1
	nonce := make([]byte, 32)

	a := initSignInput(kemEk1, nonce)
	b := initSignInput(kemEk2, nonce)
	if bytes.Equal(a, b) {
		t.Fatal("different KEMek should produce different sign inputs")
	}
}

func TestRespSignInputUnique(t *testing.T) {
	kemCt := make([]byte, 32)
	n1 := make([]byte, 32)
	n2 := make([]byte, 32)
	n2[0] = 1

	a := respSignInput(kemCt, n1, n1)
	b := respSignInput(kemCt, n2, n1)
	if bytes.Equal(a, b) {
		t.Fatal("different initNonce should produce different sign inputs")
	}
}

// ── Session secret derivation ─────────────────────────────────────────────

func TestDeriveSessionSecretDeterminism(t *testing.T) {
	kemSS := make([]byte, 32)
	initN := make([]byte, 32)
	respN := make([]byte, 32)

	s1 := deriveSessionSecret(kemSS, initN, respN)
	s2 := deriveSessionSecret(kemSS, initN, respN)
	if !bytes.Equal(s1, s2) {
		t.Fatal("deriveSessionSecret is not deterministic")
	}
}

func TestDeriveSessionSecretSensitivity(t *testing.T) {
	kemSS := make([]byte, 32)
	initN := make([]byte, 32)
	respN := make([]byte, 32)

	base := deriveSessionSecret(kemSS, initN, respN)

	// Flip one bit in KEM ss.
	kemSS2 := make([]byte, 32)
	copy(kemSS2, kemSS)
	kemSS2[0] ^= 0x01
	alt := deriveSessionSecret(kemSS2, initN, respN)

	if bytes.Equal(base, alt) {
		t.Fatal("changing kemSS did not change the derived secret")
	}
}
