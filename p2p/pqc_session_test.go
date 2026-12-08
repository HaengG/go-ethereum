package p2p

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/p2p/enr"
)

// ── helpers ────────────────────────────────────────────────────────────────

// RunPQCHandshake is an unbound compatibility helper available only to tests.
func RunPQCHandshake(rw io.ReadWriter, local *PQCNodeKey, isInitiator bool, cal pqc.TieredCAL) (*PQCSessionResult, error) {
	return runPQCHandshake(rw, local, isInitiator, cal, nil, nil)
}

// RunPQCHandshakeWithPeer is an unbound compatibility helper available only to tests.
func RunPQCHandshakeWithPeer(rw io.ReadWriter, local *PQCNodeKey, isInitiator bool, cal pqc.TieredCAL, expected *common.Hash) (*PQCSessionResult, error) {
	return runPQCHandshake(rw, local, isInitiator, cal, expected, nil)
}

// runHandshakePair runs a PQC handshake over net.Pipe() and returns both results.
func runHandshakePair(t *testing.T, initKey, respKey *PQCNodeKey) (*PQCSessionResult, *PQCSessionResult) {
	t.Helper()
	initConn, respConn := net.Pipe()
	t.Cleanup(func() { initConn.Close(); respConn.Close() })
	initConn.SetDeadline(time.Now().Add(10 * time.Second))
	respConn.SetDeadline(time.Now().Add(10 * time.Second))

	type result struct {
		res *PQCSessionResult
		err error
	}
	initCh := make(chan result, 1)
	respCh := make(chan result, 1)

	go func() {
		defer initConn.Close()
		res, err := RunPQCHandshake(initConn, initKey, true, nil)
		initCh <- result{res, err}
	}()
	go func() {
		defer respConn.Close()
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

// Framing: truncated message body.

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

	a := initSignInput(pqcSessionVersion, kemEk1, []byte("init"), nonce, nil)
	b := initSignInput(pqcSessionVersion, kemEk2, []byte("init"), nonce, nil)
	if bytes.Equal(a, b) {
		t.Fatal("different KEMek should produce different sign inputs")
	}
}

func TestRespSignInputUnique(t *testing.T) {
	kemCt := make([]byte, 32)
	n1 := make([]byte, 32)
	n2 := make([]byte, 32)
	n2[0] = 1

	a := respSignInput(pqcSessionVersion, []byte("ek"), kemCt, []byte("init"), []byte("resp"), n1, n1, nil)
	b := respSignInput(pqcSessionVersion, []byte("ek"), kemCt, []byte("init"), []byte("resp"), n2, n1, nil)
	if bytes.Equal(a, b) {
		t.Fatal("different initNonce should produce different sign inputs")
	}
}

// ── Session secret derivation ─────────────────────────────────────────────

func TestDeriveSessionSecretDeterminism(t *testing.T) {
	kemSS := make([]byte, 32)
	initN := make([]byte, 32)
	respN := make([]byte, 32)

	s1 := deriveSessionSecret(kemSS, transcriptHash(pqcSessionVersion, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), initN, respN, nil))
	s2 := deriveSessionSecret(kemSS, transcriptHash(pqcSessionVersion, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), initN, respN, nil))
	if !bytes.Equal(s1, s2) {
		t.Fatal("deriveSessionSecret is not deterministic")
	}
}

func TestDeriveSessionSecretSensitivity(t *testing.T) {
	kemSS := make([]byte, 32)
	initN := make([]byte, 32)
	respN := make([]byte, 32)

	base := deriveSessionSecret(kemSS, transcriptHash(pqcSessionVersion, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), initN, respN, nil))

	// Flip one bit in KEM ss.
	kemSS2 := make([]byte, 32)
	copy(kemSS2, kemSS)
	kemSS2[0] ^= 0x01
	alt := deriveSessionSecret(kemSS2, transcriptHash(pqcSessionVersion, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), initN, respN, nil))

	if bytes.Equal(base, alt) {
		t.Fatal("changing kemSS did not change the derived secret")
	}
}

// runPQCWithTestPeer closes both pipe ends on failure so rejection tests cannot
// leave the other peer blocked waiting for a response.
func runPQCWithTestPeer(t *testing.T, local *PQCNodeKey, initiator bool, cal pqc.TieredCAL, expected *common.Hash, peer func(net.Conn) error) (*PQCSessionResult, error) {
	t.Helper()
	conn, peerConn := net.Pipe()
	t.Cleanup(func() { conn.Close(); peerConn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	peerConn.SetDeadline(time.Now().Add(10 * time.Second))
	peerErr := make(chan error, 1)
	go func() {
		defer peerConn.Close()
		peerErr <- peer(peerConn)
	}()
	res, err := RunPQCHandshakeWithPeer(conn, local, initiator, cal, expected)
	conn.Close()
	if err := <-peerErr; err != nil {
		t.Fatalf("test peer: %v", err)
	}
	return res, err
}

func newPQCSessionTestKey(t *testing.T) *PQCNodeKey {
	t.Helper()
	key, err := GeneratePQCNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// pqcSessionTestCAL records KEM operations to check rejection precedes key
// exchange and ephemeral private keys are cleared on every return path.
type pqcSessionTestCAL struct {
	pqc.TieredCAL
	verifications  int
	privateKeys    [][]byte
	sharedSecrets  [][]byte
	encapsulations int
	decapsulations int
}

func (c *pqcSessionTestCAL) DSAVerify(tier pqc.SecurityTier, pub, msg, sig []byte) bool {
	c.verifications++
	return c.TieredCAL.DSAVerify(tier, pub, msg, sig)
}

func TestPQCHandshakeBoundMissingBinding(t *testing.T) {
	key := newPQCSessionTestKey(t)
	hash := key.DSAPubKeyHash()
	for _, tc := range []struct {
		initiator bool
		expected  *common.Hash
		binding   []byte
	}{
		{true, &hash, nil}, {true, &hash, []byte{}},
		{false, nil, nil}, {false, &hash, nil},
		{true, nil, []byte("shared pair")},
	} {
		// nil rw proves rejection occurs before I/O or key generation.
		res, err := RunPQCHandshakeBound(nil, key, tc.initiator, nil, tc.expected, tc.binding)
		if res != nil || !errors.Is(err, ErrMissingBinding) {
			t.Fatalf("initiator=%t: got %v, %v", tc.initiator, res, err)
		}
	}
}

func TestPQCHandshakeBoundReflectedInit(t *testing.T) {
	key := newPQCSessionTestKey(t)
	binding := []byte("shared symmetric RLPx node pair")
	init := &pqcInitMsg{Version: pqcSessionVersion, KEMek: key.KEMek, DSAPub: key.DSAPubKey}
	var err error
	init.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, key.DSASecKey,
		initSignInput(init.Version, init.KEMek, init.DSAPub, init.Nonce[:], binding))
	if err != nil {
		t.Fatal(err)
	}
	rw := new(bytes.Buffer)
	if err := sendMsg(rw, init); err != nil {
		t.Fatal(err)
	}
	cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
	res, err := RunPQCHandshakeBound(rw, key, false, cal, nil, binding)
	if res != nil || !errors.Is(err, ErrSelfReflection) {
		t.Fatalf("reflected init: %v, %v", res, err)
	}
	if cal.verifications != 0 || cal.encapsulations != 0 {
		t.Fatal("reflection performed signature verification or KEM exchange")
	}
}

func TestPQCHandshakeIdentityCheckBeforeVerify(t *testing.T) {
	local, remote := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	expected := common.Hash{1}
	for _, initiator := range []bool{true, false} {
		cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
		res, err := runPQCWithTestPeer(t, local, initiator, cal, &expected, func(conn net.Conn) error {
			if !initiator {
				return sendMsg(conn, &pqcInitMsg{Version: pqcSessionVersion, DSAPub: remote.DSAPubKey})
			}
			var init pqcInitMsg
			if err := recvMsg(conn, &init); err != nil {
				return err
			}
			return sendMsg(conn, &pqcRespMsg{Version: pqcSessionVersion, DSAPub: remote.DSAPubKey, InitNonce: init.Nonce})
		})
		if res != nil || !errors.Is(err, ErrPeerIdentityMismatch) {
			t.Fatalf("initiator=%t: got %v, %v", initiator, res, err)
		}
		if cal.verifications != 0 {
			t.Fatal("verified a signature before rejecting the wrong peer hash")
		}
	}
}

func (c *pqcSessionTestCAL) KEMKeyGen() ([]byte, []byte, error) {
	ek, dk, err := c.TieredCAL.KEMKeyGen()
	c.privateKeys = append(c.privateKeys, dk)
	return ek, dk, err
}

func (c *pqcSessionTestCAL) KEMEncapsulate(ek []byte) ([]byte, []byte, error) {
	c.encapsulations++
	ct, ss, err := c.TieredCAL.KEMEncapsulate(ek)
	c.sharedSecrets = append(c.sharedSecrets, ss)
	return ct, ss, err
}

func (c *pqcSessionTestCAL) KEMDecapsulate(dk, ct []byte) ([]byte, error) {
	c.decapsulations++
	ss, err := c.TieredCAL.KEMDecapsulate(dk, ct)
	c.sharedSecrets = append(c.sharedSecrets, ss)
	return ss, err
}

func (c *pqcSessionTestCAL) checkCleared(t *testing.T) {
	t.Helper()
	for _, dk := range c.privateKeys {
		if len(dk) == 0 || !bytes.Equal(dk, make([]byte, len(dk))) {
			t.Fatal("ephemeral decapsulation key was not cleared")
		}
	}
	for _, ss := range c.sharedSecrets {
		if len(ss) == 0 || !bytes.Equal(ss, make([]byte, len(ss))) {
			t.Fatal("KEM shared secret was not cleared")
		}
	}
}

func TestPQCHandshakeRejectInitiatorTampering(t *testing.T) {
	initKey, respKey := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	otherKey := newPQCSessionTestKey(t)
	tests := []struct {
		name   string
		mutate func(*pqcInitMsg)
	}{
		{"signature", func(m *pqcInitMsg) { m.DSASig[0] ^= 1 }},
		{"kem key", func(m *pqcInitMsg) { m.KEMek[0] ^= 1 }},
		{"identity", func(m *pqcInitMsg) { m.DSAPub = otherKey.DSAPubKey }},
		{"nonce", func(m *pqcInitMsg) { m.Nonce[0] ^= 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			msg := pqcInitMsg{Version: pqcSessionVersion, KEMek: bytes.Clone(initKey.KEMek), DSAPub: initKey.DSAPubKey}
			var err error
			msg.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, initKey.DSASecKey, initSignInput(msg.Version, msg.KEMek, msg.DSAPub, msg.Nonce[:], nil))
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(&msg)
			cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
			res, err := runPQCWithTestPeer(t, respKey, false, cal, nil, func(conn net.Conn) error {
				return sendMsg(conn, &msg)
			})
			if !errors.Is(err, ErrInvalidPeerSignature) || res != nil {
				t.Fatalf("got result %v, error %v; want nil, ErrInvalidPeerSignature", res, err)
			}
			if cal.encapsulations != 0 {
				t.Fatal("encapsulated after invalid signature")
			}
		})
	}
}

func TestPQCHandshakeRejectResponderTampering(t *testing.T) {
	initKey, respKey := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	tests := []struct {
		name   string
		mutate func(*pqcRespMsg)
		want   error
	}{
		{"signature", func(m *pqcRespMsg) { m.DSASig[0] ^= 1 }, ErrInvalidPeerSignature},
		{"ciphertext", func(m *pqcRespMsg) { m.KEMct[0] ^= 1 }, ErrInvalidPeerSignature},
		{"identity", func(m *pqcRespMsg) { m.DSAPub = initKey.DSAPubKey }, ErrSelfReflection},
		{"responder nonce", func(m *pqcRespMsg) { m.RespNonce[0] ^= 1 }, ErrInvalidPeerSignature},
		{"initiator nonce", func(m *pqcRespMsg) { m.InitNonce[0] ^= 1 }, ErrNonceMismatch},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
			res, err := runPQCWithTestPeer(t, initKey, true, cal, nil, func(conn net.Conn) error {
				var init pqcInitMsg
				if err := recvMsg(conn, &init); err != nil {
					return err
				}
				ct, ss, err := pqc.Default.KEMEncapsulate(init.KEMek)
				if err != nil {
					return err
				}
				defer clear(ss)
				resp := pqcRespMsg{Version: pqcSessionVersion, KEMct: ct, DSAPub: respKey.DSAPubKey, InitNonce: init.Nonce}
				resp.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, respKey.DSASecKey, respSignInput(resp.Version, init.KEMek, resp.KEMct, init.DSAPub, resp.DSAPub, resp.InitNonce[:], resp.RespNonce[:], nil))
				if err != nil {
					return err
				}
				test.mutate(&resp)
				if test.want == ErrNonceMismatch {
					// Even a correctly signed response must echo the original nonce.
					resp.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, respKey.DSASecKey, respSignInput(resp.Version, init.KEMek, resp.KEMct, init.DSAPub, resp.DSAPub, resp.InitNonce[:], resp.RespNonce[:], nil))
					if err != nil {
						return err
					}
				}
				return sendMsg(conn, &resp)
			})
			if !errors.Is(err, test.want) || res != nil {
				t.Fatalf("got result %v, error %v; want nil, %v", res, err, test.want)
			}
			if cal.decapsulations != 0 {
				t.Fatal("decapsulated after invalid response")
			}
			cal.checkCleared(t)
		})
	}
}

func TestPQCHandshakeEphemeralKEM(t *testing.T) {
	initKey, respKey := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	staticDk := bytes.Clone(initKey.KEMdk)
	cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
	var transmittedKeys [][]byte
	for i := 0; i < 2; i++ {
		res, err := runPQCWithTestPeer(t, initKey, true, cal, nil, func(conn net.Conn) error {
			var init pqcInitMsg
			if err := recvMsg(conn, &init); err != nil {
				return err
			}
			transmittedKeys = append(transmittedKeys, bytes.Clone(init.KEMek))
			// Replay the captured first frame into the real responder.
			var frame bytes.Buffer
			if err := sendMsg(&frame, &init); err != nil {
				return err
			}
			rw := struct {
				io.Reader
				io.Writer
			}{io.MultiReader(&frame, conn), conn}
			_, err := RunPQCHandshake(rw, respKey, false, nil)
			return err
		})
		if err != nil || res == nil || !res.Verified {
			t.Fatalf("handshake: result %v, error %v", res, err)
		}
	}
	if bytes.Equal(transmittedKeys[0], transmittedKeys[1]) {
		t.Fatal("handshakes transmitted the same ephemeral KEM key")
	}
	for _, ek := range transmittedKeys {
		if bytes.Equal(ek, initKey.KEMek) {
			t.Fatal("handshake transmitted the static KEM key")
		}
	}
	if len(cal.privateKeys) != 2 || cal.decapsulations != 2 {
		t.Fatal("expected a fresh KEM keypair and decapsulation for each handshake")
	}
	cal.checkCleared(t)
	if !bytes.Equal(initKey.KEMdk, staticDk) {
		t.Fatal("handshake modified the static KEM private key")
	}
}

func TestPQCHandshakeWithPeer(t *testing.T) {
	local, remote := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	var record enr.Record
	record.Set(enr.PCDSAPK(remote.DSAPubKeyHash()))
	var entry enr.PCDSAPK
	if err := record.Load(&entry); err != nil {
		t.Fatal(err)
	}
	for _, initiator := range []bool{true, false} {
		for _, match := range []bool{true, false} {
			t.Run(fmt.Sprintf("initiator=%t/match=%t", initiator, match), func(t *testing.T) {
				expected := common.Hash(entry)
				if !match {
					expected[0] ^= 1
				}
				cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
				res, err := runPQCWithTestPeer(t, local, initiator, cal, &expected, func(conn net.Conn) error {
					localHash := local.DSAPubKeyHash()
					peerRes, err := RunPQCHandshakeWithPeer(conn, remote, !initiator, nil, &localHash)
					if !match {
						// A rejected handshake cannot complete at either peer.
						if peerRes != nil || err == nil {
							return errors.New("peer unexpectedly completed rejected handshake")
						}
						return nil
					}
					return err
				})
				if match {
					if err != nil || res == nil || !res.Verified || !bytes.Equal(res.RemoteDSAPub, remote.DSAPubKey) {
						t.Fatalf("matching identity: result %v, error %v", res, err)
					}
				} else {
					if !errors.Is(err, ErrPeerIdentityMismatch) || res != nil {
						t.Fatalf("got result %v, error %v; want nil, ErrPeerIdentityMismatch", res, err)
					}
					if cal.encapsulations != 0 || cal.decapsulations != 0 {
						t.Fatal("performed KEM exchange for mismatched identity")
					}
				}
				cal.checkCleared(t)
			})
		}
	}
}

// Check every field, the protocol version and field boundaries independently.
func checkPQCTranscriptBinding(t *testing.T, fields [][]byte, build func(uint, [][]byte) []byte) {
	t.Helper()
	base := build(pqcSessionVersion, fields)
	if bytes.Equal(base, build(pqcSessionVersion+1, fields)) {
		t.Fatal("version is not bound")
	}
	for i := range fields {
		changed := append([][]byte(nil), fields...)
		changed[i] = bytes.Clone(fields[i])
		changed[i][0] ^= 1
		if bytes.Equal(base, build(pqcSessionVersion, changed)) {
			t.Fatalf("field %d is not bound", i)
		}
	}
	a, b := append([][]byte(nil), fields...), append([][]byte(nil), fields...)
	a[0], a[1] = []byte("a"), []byte("bc")
	b[0], b[1] = []byte("ab"), []byte("c")
	if bytes.Equal(build(pqcSessionVersion, a), build(pqcSessionVersion, b)) {
		t.Fatal("field boundaries are ambiguous")
	}
}

func TestInitSignInputBinding(t *testing.T) {
	checkPQCTranscriptBinding(t, [][]byte{[]byte("ek"), []byte("init"), []byte("in"), []byte("cb")}, func(v uint, f [][]byte) []byte {
		return initSignInput(v, f[0], f[1], f[2], f[3])
	})
	want := "purechain-p2p-init-v2\x00\x00\x00\x02\x00\x00\x00\x02ek\x00\x00\x00\x04init\x00\x00\x00\x02in\x00\x00\x00\x02cb"
	if got := initSignInput(2, []byte("ek"), []byte("init"), []byte("in"), []byte("cb")); string(got) != want {
		t.Fatalf("initiator signing input: got %x, want %x", got, want)
	}
}

func TestRespSignInputBinding(t *testing.T) {
	checkPQCTranscriptBinding(t, [][]byte{[]byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), []byte("in"), []byte("rn"), []byte("cb")}, func(v uint, f [][]byte) []byte {
		return respSignInput(v, f[0], f[1], f[2], f[3], f[4], f[5], f[6])
	})
	want := "purechain-p2p-resp-v2\x00\x00\x00\x02\x00\x00\x00\x02ek\x00\x00\x00\x02ct\x00\x00\x00\x04init\x00\x00\x00\x04resp\x00\x00\x00\x02in\x00\x00\x00\x02rn\x00\x00\x00\x02cb"
	if got := respSignInput(2, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), []byte("in"), []byte("rn"), []byte("cb")); string(got) != want {
		t.Fatalf("responder signing input: got %x, want %x", got, want)
	}
}

func TestDeriveSessionSecretTranscriptBinding(t *testing.T) {
	checkPQCTranscriptBinding(t, [][]byte{[]byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), []byte("in"), []byte("rn"), []byte("cb")}, func(v uint, f [][]byte) []byte {
		return deriveSessionSecret([]byte("shared secret"), transcriptHash(v, f[0], f[1], f[2], f[3], f[4], f[5], f[6]))
	})
	// Reproduce with Python 3 (RFC 5869 extract and one expand block):
	// import hashlib, hmac, struct
	// fields = [b'ek', b'ct', b'init', b'resp', b'in', b'rn', b'cb']
	// enc = struct.pack('>I', 2) + b''.join(struct.pack('>I', len(f)) + f for f in fields)
	// th = hashlib.sha256(enc).digest()
	// prk = hmac.digest(th, b'shared secret', 'sha256')
	// print(hmac.digest(prk, b'purechain-p2p-pqc-v2-sess' + b'\x01', 'sha256').hex())
	want := "789819630c6616b9ad7cc13700ccd0faae9bc2a97dcab512c9f3e227311ce76f"
	got := deriveSessionSecret([]byte("shared secret"), transcriptHash(2, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), []byte("in"), []byte("rn"), []byte("cb")))
	if fmt.Sprintf("%x", got) != want {
		t.Fatalf("session secret: got %x, want %s", got, want)
	}
}

func TestDeriveSessionConfirmationKey(t *testing.T) {
	th := transcriptHash(2, []byte("ek"), []byte("ct"), []byte("init"), []byte("resp"), []byte("in"), []byte("rn"), []byte("cb"))
	// Use the Python recipe above with the -conf label, then compute
	// hmac.digest(key, b'purechain-p2p-fin-mac-v2' + th, 'sha256').hex().
	key := derivePQCKey([]byte("shared secret"), th, "purechain-p2p-pqc-v2-conf")
	defer clear(key)
	if got := fmt.Sprintf("%x", key); got != "2def6f6ebd2bf87787d02b1f13354e088809592269c8adef1a2f80d5124641ef" {
		t.Fatalf("confirmation key: %s", got)
	}
	if bytes.Equal(key, deriveSessionSecret([]byte("shared secret"), th)) {
		t.Fatal("session and confirmation keys must be independent")
	}
	if got := fmt.Sprintf("%x", finConfirmMAC(key, th)); got != "ec021768301116b0077af12d87a6d7fc0551fb9ac227134662ed9a7075a73036" {
		t.Fatalf("confirmation MAC: %s", got)
	}
	if got := finSignInput(th); !bytes.Equal(got, append([]byte("purechain-p2p-fin-sig-v2"), th...)) {
		t.Fatalf("finish signing input: %x", got)
	}
}

func TestPQCHandshakeReplay(t *testing.T) {
	initKey, respKey := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
	var capturedInit pqcInitMsg
	var capturedFin pqcFinMsg
	var leakedDk []byte
	// Capture frames from a successful handshake, including a copy of its
	// ephemeral private key to model an attacker learning only that key.
	res, err := runPQCWithTestPeer(t, initKey, true, cal, nil, func(conn net.Conn) error {
		if err := recvMsg(conn, &capturedInit); err != nil {
			return err
		}
		leakedDk = bytes.Clone(cal.privateKeys[0])
		var frame, captured bytes.Buffer
		if err := sendMsg(&frame, &capturedInit); err != nil {
			return err
		}
		rw := struct {
			io.Reader
			io.Writer
		}{io.TeeReader(io.MultiReader(&frame, conn), &captured), conn}
		if _, err := RunPQCHandshake(rw, respKey, false, nil); err != nil {
			return err
		}
		var init pqcInitMsg
		if err := recvMsg(&captured, &init); err != nil {
			return err
		}
		return recvMsg(&captured, &capturedFin)
	})
	defer clear(leakedDk)
	if err != nil || res == nil {
		t.Fatalf("capture handshake: result %v, error %v", res, err)
	}
	cal.checkCleared(t)
	for _, test := range []struct {
		name string
		want error
	}{
		{"no finish", io.EOF},
		{"replayed finish", ErrKeyConfirmation},
		{"wrong MAC", ErrKeyConfirmation},
		{"tampered signature", ErrInvalidPeerSignature},
		{"leaked ephemeral key and replayed signature", ErrInvalidPeerSignature},
		{"wrong finish version", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			respCAL := &pqcSessionTestCAL{TieredCAL: pqc.Default}
			res, err := runPQCWithTestPeer(t, respKey, false, respCAL, nil, func(conn net.Conn) error {
				if err := sendMsg(conn, &capturedInit); err != nil {
					return err
				}
				var resp pqcRespMsg
				if err := recvMsg(conn, &resp); err != nil {
					return err
				}
				if test.name == "no finish" {
					return nil // Close without confirming: responder must reject.
				}
				if test.name == "replayed finish" {
					return sendMsg(conn, &capturedFin)
				}
				ss, err := pqc.Default.KEMDecapsulate(leakedDk, resp.KEMct)
				if err != nil {
					return err
				}
				defer clear(ss)
				th := transcriptHash(resp.Version, capturedInit.KEMek, resp.KEMct, capturedInit.DSAPub, resp.DSAPub, capturedInit.Nonce[:], resp.RespNonce[:], nil)
				key := derivePQCKey(ss, th, "purechain-p2p-pqc-v2-conf")
				defer clear(key)
				fin := pqcFinMsg{Version: pqcSessionVersion, ConfirmMAC: finConfirmMAC(key, th)}
				if test.name == "leaked ephemeral key and replayed signature" {
					// Correct MAC from the leaked key is insufficient without a
					// fresh signature from the uncompromised long-term identity.
					fin.DSASig = bytes.Clone(capturedFin.DSASig)
				} else {
					fin.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, initKey.DSASecKey, finSignInput(th))
					if err != nil {
						return err
					}
				}
				switch test.name {
				case "wrong MAC":
					fin.ConfirmMAC[0] ^= 1
				case "tampered signature":
					fin.DSASig[0] ^= 1
				case "wrong finish version":
					fin.Version++
				}
				return sendMsg(conn, &fin)
			})
			if res != nil || err == nil {
				t.Fatalf("replay accepted: result %v, error %v", res, err)
			}
			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.want == nil && !strings.Contains(err.Error(), "unsupported finish version") {
				t.Fatalf("got %v, want unsupported finish version", err)
			}
			if respCAL.encapsulations != 1 {
				t.Fatal("captured init did not reach key confirmation")
			}
			respCAL.checkCleared(t)
		})
	}
}

func TestPQCHandshakeSelfReflection(t *testing.T) {
	key := newPQCSessionTestKey(t)
	for _, initiator := range []bool{true, false} {
		t.Run(fmt.Sprintf("initiator=%t", initiator), func(t *testing.T) {
			cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
			res, err := runPQCWithTestPeer(t, key, initiator, cal, nil, func(conn net.Conn) error {
				if !initiator {
					peerRes, err := RunPQCHandshake(conn, key, true, nil)
					if peerRes != nil || err == nil {
						return errors.New("reflected handshake completed")
					}
					return nil
				}
				// Exercise initiator rejection independently: a real responder
				// with the same key would already reject the first frame.
				var init pqcInitMsg
				if err := recvMsg(conn, &init); err != nil {
					return err
				}
				resp := pqcRespMsg{Version: pqcSessionVersion, DSAPub: key.DSAPubKey, InitNonce: init.Nonce}
				var err error
				resp.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, key.DSASecKey, respSignInput(resp.Version, init.KEMek, resp.KEMct, init.DSAPub, resp.DSAPub, resp.InitNonce[:], resp.RespNonce[:], nil))
				if err != nil {
					return err
				}
				return sendMsg(conn, &resp)
			})
			if res != nil || !errors.Is(err, ErrSelfReflection) {
				t.Fatalf("got result %v, error %v; want ErrSelfReflection", res, err)
			}
			if cal.encapsulations != 0 || cal.decapsulations != 0 {
				t.Fatal("performed KEM exchange with own identity")
			}
			cal.checkCleared(t)
		})
	}
}

func TestPQCHandshakeChannelBinding(t *testing.T) {
	local, remote := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	for _, initiator := range []bool{true, false} {
		for _, match := range []bool{true, false} {
			t.Run(fmt.Sprintf("initiator=%t/match=%t", initiator, match), func(t *testing.T) {
				binding, peerBinding := []byte("RLPx channel A"), []byte("RLPx channel A")
				if !match {
					peerBinding = []byte("RLPx channel B")
				}
				cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
				remoteHash := remote.DSAPubKeyHash()
				var peerRes *PQCSessionResult
				conn, peerConn := net.Pipe()
				defer conn.Close()
				defer peerConn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				peerConn.SetDeadline(time.Now().Add(10 * time.Second))
				peerErr := make(chan error, 1)
				go func() {
					defer peerConn.Close()
					localHash := local.DSAPubKeyHash()
					var err error
					peerRes, err = RunPQCHandshakeBound(peerConn, remote, !initiator, nil, &localHash, peerBinding)
					peerErr <- err
				}()
				res, err := RunPQCHandshakeBound(conn, local, initiator, cal, &remoteHash, binding)
				conn.Close()
				remoteErr := <-peerErr
				if match {
					if err != nil || remoteErr != nil || res == nil || peerRes == nil || !bytes.Equal(res.SharedSecret, peerRes.SharedSecret) {
						t.Fatalf("bound handshake: local %v, remote %v", err, remoteErr)
					}
				} else {
					if res != nil || peerRes != nil || err == nil || remoteErr == nil {
						t.Fatalf("binding mismatch established session: local %v, remote %v", err, remoteErr)
					}
					if !errors.Is(err, ErrInvalidPeerSignature) && !errors.Is(remoteErr, ErrInvalidPeerSignature) {
						t.Fatalf("binding mismatch did not fail authentication: local %v, remote %v", err, remoteErr)
					}
					if cal.encapsulations != 0 || cal.decapsulations != 0 {
						t.Fatal("performed KEM exchange despite binding mismatch")
					}
				}
				cal.checkCleared(t)
			})
		}
	}
}

func TestPQCHandshakeWrongVersion(t *testing.T) {
	local, remote := newPQCSessionTestKey(t), newPQCSessionTestKey(t)
	for _, initiator := range []bool{true, false} {
		t.Run(fmt.Sprintf("initiator=%t", initiator), func(t *testing.T) {
			cal := &pqcSessionTestCAL{TieredCAL: pqc.Default}
			res, err := runPQCWithTestPeer(t, local, initiator, cal, nil, func(conn net.Conn) error {
				if !initiator {
					init := pqcInitMsg{Version: pqcSessionVersion + 1, KEMek: remote.KEMek, DSAPub: remote.DSAPubKey}
					var err error
					init.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, remote.DSASecKey, initSignInput(init.Version, init.KEMek, init.DSAPub, init.Nonce[:], nil))
					if err != nil {
						return err
					}
					return sendMsg(conn, &init)
				}
				var init pqcInitMsg
				if err := recvMsg(conn, &init); err != nil {
					return err
				}
				resp := pqcRespMsg{Version: pqcSessionVersion + 1, DSAPub: remote.DSAPubKey, InitNonce: init.Nonce}
				var err error
				resp.DSASig, err = pqc.Default.DSASign(pqc.TierConsensus, remote.DSASecKey, respSignInput(resp.Version, init.KEMek, resp.KEMct, init.DSAPub, resp.DSAPub, resp.InitNonce[:], resp.RespNonce[:], nil))
				if err != nil {
					return err
				}
				return sendMsg(conn, &resp)
			})
			if res != nil || err == nil || !strings.Contains(err.Error(), "unsupported version") {
				t.Fatalf("got result %v, error %v; want unsupported version", res, err)
			}
			if cal.encapsulations != 0 || cal.decapsulations != 0 {
				t.Fatal("performed KEM exchange with unsupported version")
			}
			cal.checkCleared(t)
		})
	}
}

func TestPQCHandshakeInvalidLocalKey(t *testing.T) {
	for _, initiator := range []bool{true, false} {
		for _, local := range []*PQCNodeKey{nil, {}, {DSAPubKey: []byte("pub")}, {DSASecKey: []byte("sec")}} {
			// A nil transport also verifies rejection happens before any I/O.
			for _, run := range []func() (*PQCSessionResult, error){
				func() (*PQCSessionResult, error) { return RunPQCHandshake(nil, local, initiator, nil) },
				func() (*PQCSessionResult, error) { return RunPQCHandshakeWithPeer(nil, local, initiator, nil, nil) },
				func() (*PQCSessionResult, error) {
					return RunPQCHandshakeBound(nil, local, initiator, nil, &common.Hash{}, []byte("binding"))
				},
			} {
				res, err := run()
				if res != nil || !errors.Is(err, ErrInvalidLocalKey) {
					t.Fatalf("got result %v, error %v; want ErrInvalidLocalKey", res, err)
				}
			}
		}
	}
}

func TestPQCHandshakeMessageSizeLimit(t *testing.T) {
	// A length prefix just over the cap must be rejected before reading a body.
	var msg pqcInitMsg
	err := recvMsg(bytes.NewReader([]byte{0, 0, 0x40, 1}), &msg)
	if err == nil || !strings.Contains(err.Error(), "message too large") {
		t.Fatalf("oversized frame: %v", err)
	}
	// The cap itself is allowed, so a missing body produces EOF instead.
	err = recvMsg(bytes.NewReader([]byte{0, 0, 0x40, 0}), &msg)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("frame at size limit: got %v, want EOF", err)
	}
}
