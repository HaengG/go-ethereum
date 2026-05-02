// Package p2p PQC session — post-RLPx quantum-safe session augmentation.
//
// Protocol (runs over the already-encrypted RLPx channel):
//
//	Initiator                        Responder
//	─────────────────────────────────────────────────────────────────
//	pqcInitMsg{KEMek, DSAPub,         →
//	           Nonce, DSASig}
//	                                  ← pqcRespMsg{KEMct, DSAPub,
//	                                               Nonce, DSASig}
//
//	Both sides derive:
//	  sharedSecret = HKDF-SHA256(KEM_ss, initNonce || respNonce)
//
// The KEM_ss comes from ML-KEM encapsulation (PC-KEM-Session profile).
// DSASig authenticates the sender's ML-DSA TierConsensus key.
package p2p

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/ethereum/go-ethereum/common"
	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/rlp"
	"golang.org/x/crypto/hkdf"
)

// pqcSessionVersion is the wire version of the PQC handshake protocol.
const pqcSessionVersion uint = 1

// PQCNodeKey holds the local node's PQC keys for P2P session negotiation.
type PQCNodeKey struct {
	// ML-DSA TierConsensus: used for node identity authentication.
	DSASecKey []byte
	DSAPubKey []byte

	// ML-KEM Session: used for quantum-resistant key exchange.
	KEMdk []byte // decapsulation key (private)
	KEMek []byte // encapsulation key (public, shared with peers)
}

// DSAPubKeyHash returns Keccak256(DSAPubKey) — the value stored in the ENR.
func (k *PQCNodeKey) DSAPubKeyHash() common.Hash {
	return pqc.PubkeyHash(k.DSAPubKey)
}

// PQCSessionResult holds the outcome of a successful PQC post-handshake.
type PQCSessionResult struct {
	SharedSecret  []byte // 32-byte HKDF-derived session secret
	RemoteDSAPub  []byte // peer's ML-DSA TierConsensus public key
	RemoteDSAAddr common.Address // pqc.PubkeyToAddress(RemoteDSAPub)
	Verified      bool   // true if peer's ML-DSA signature was valid
}

// GeneratePQCNodeKey creates a fresh PQCNodeKey using pqc.Default.
func GeneratePQCNodeKey() (*PQCNodeKey, error) {
	return GeneratePQCNodeKeyWithCAL(nil)
}

// GeneratePQCNodeKeyWithCAL creates a fresh PQCNodeKey using the provided CAL.
func GeneratePQCNodeKeyWithCAL(cal pqc.TieredCAL) (*PQCNodeKey, error) {
	if cal == nil {
		cal = pqc.Default
	}
	dsaPub, dsaSec, err := cal.DSAKeyGen(pqc.TierConsensus)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc: dsa keygen: %w", err)
	}
	kemEk, kemDk, err := cal.KEMKeyGen()
	if err != nil {
		return nil, fmt.Errorf("p2p pqc: kem keygen: %w", err)
	}
	return &PQCNodeKey{
		DSASecKey: dsaSec,
		DSAPubKey: dsaPub,
		KEMdk:     kemDk,
		KEMek:     kemEk,
	}, nil
}

// ── wire types ────────────────────────────────────────────────────────────────

// pqcInitMsg is sent by the handshake initiator.
type pqcInitMsg struct {
	Version uint
	KEMek   []byte   // ML-KEM encapsulation key
	DSAPub  []byte   // ML-DSA TierConsensus public key
	Nonce   [32]byte // random anti-replay nonce
	DSASig  []byte   // sign("purechain-p2p-init" || KEMek || Nonce[:])
}

// pqcRespMsg is sent by the handshake responder.
type pqcRespMsg struct {
	Version  uint
	KEMct    []byte   // ML-KEM ciphertext (encapsulation of initiator's KEMek)
	DSAPub   []byte   // ML-DSA TierConsensus public key
	InitNonce [32]byte // echo of initiator's nonce (binds response)
	RespNonce [32]byte // fresh responder nonce
	DSASig   []byte   // sign("purechain-p2p-resp" || KEMct || InitNonce[:] || RespNonce[:])
}

// ── framing ───────────────────────────────────────────────────────────────────

// sendMsg RLP-encodes msg and writes it with a 4-byte big-endian length prefix.
func sendMsg(w io.Writer, msg interface{}) error {
	encoded, err := rlp.EncodeToBytes(msg)
	if err != nil {
		return fmt.Errorf("p2p pqc: encode: %w", err)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(encoded)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return fmt.Errorf("p2p pqc: write len: %w", err)
	}
	if _, err := w.Write(encoded); err != nil {
		return fmt.Errorf("p2p pqc: write body: %w", err)
	}
	return nil
}

// recvMsg reads a length-prefixed message and RLP-decodes it into msg.
func recvMsg(r io.Reader, msg interface{}) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return fmt.Errorf("p2p pqc: read len: %w", err)
	}
	size := binary.BigEndian.Uint32(lenBuf[:])
	if size > 1<<20 { // 1 MiB sanity cap
		return errors.New("p2p pqc: message too large")
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return fmt.Errorf("p2p pqc: read body: %w", err)
	}
	if err := rlp.DecodeBytes(buf, msg); err != nil {
		return fmt.Errorf("p2p pqc: decode: %w", err)
	}
	return nil
}

// ── signing helpers ───────────────────────────────────────────────────────────

// initSignInput builds the canonical message the initiator signs.
func initSignInput(kemEk, nonce []byte) []byte {
	label := []byte("purechain-p2p-init")
	buf := make([]byte, len(label)+len(kemEk)+len(nonce))
	n := copy(buf, label)
	n += copy(buf[n:], kemEk)
	copy(buf[n:], nonce)
	return buf
}

// respSignInput builds the canonical message the responder signs.
func respSignInput(kemCt, initNonce, respNonce []byte) []byte {
	label := []byte("purechain-p2p-resp")
	buf := make([]byte, len(label)+len(kemCt)+len(initNonce)+len(respNonce))
	n := copy(buf, label)
	n += copy(buf[n:], kemCt)
	n += copy(buf[n:], initNonce)
	copy(buf[n:], respNonce)
	return buf
}

// ── session secret derivation ─────────────────────────────────────────────────

// deriveSessionSecret produces a 32-byte session secret from the KEM shared
// secret and both nonces using HKDF-SHA256.
func deriveSessionSecret(kemSS, initNonce, respNonce []byte) []byte {
	salt := make([]byte, len(initNonce)+len(respNonce))
	copy(salt, initNonce)
	copy(salt[len(initNonce):], respNonce)
	r := hkdf.New(sha256.New, kemSS, salt, []byte("purechain-p2p-pqc"))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		panic("p2p pqc: hkdf: " + err.Error())
	}
	return out
}

// ── handshake ─────────────────────────────────────────────────────────────────

// RunPQCHandshake performs the post-RLPx PQC session establishment.
// rw must be the established (encrypted) connection — typically the
// io.ReadWriter provided by rlpx.Conn after Handshake() completes.
// local is the node's PQC key material; cal defaults to pqc.Default if nil.
// The function is goroutine-safe: it only reads/writes to rw serially.
func RunPQCHandshake(rw io.ReadWriter, local *PQCNodeKey, isInitiator bool, cal pqc.TieredCAL) (*PQCSessionResult, error) {
	if cal == nil {
		cal = pqc.Default
	}
	if isInitiator {
		return runPQCInitiator(rw, local, cal)
	}
	return runPQCResponder(rw, local, cal)
}

func runPQCInitiator(rw io.ReadWriter, local *PQCNodeKey, cal pqc.TieredCAL) (*PQCSessionResult, error) {
	// 1. Build and send pqcInitMsg.
	var initNonce [32]byte
	if _, err := rand.Read(initNonce[:]); err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: nonce: %w", err)
	}
	sigInput := initSignInput(local.KEMek, initNonce[:])
	sig, err := cal.DSASign(pqc.TierConsensus, local.DSASecKey, sigInput)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: sign: %w", err)
	}
	initMsg := &pqcInitMsg{
		Version: pqcSessionVersion,
		KEMek:   local.KEMek,
		DSAPub:  local.DSAPubKey,
		DSASig:  sig,
	}
	copy(initMsg.Nonce[:], initNonce[:])
	if err := sendMsg(rw, initMsg); err != nil {
		return nil, err
	}

	// 2. Receive pqcRespMsg.
	var resp pqcRespMsg
	if err := recvMsg(rw, &resp); err != nil {
		return nil, err
	}
	if resp.Version != pqcSessionVersion {
		return nil, fmt.Errorf("p2p pqc initiator: unsupported version %d", resp.Version)
	}

	// 3. Verify responder's DSA signature.
	respSigInput := respSignInput(resp.KEMct, resp.InitNonce[:], resp.RespNonce[:])
	verified := cal.DSAVerify(pqc.TierConsensus, resp.DSAPub, respSigInput, resp.DSASig)

	// 4. Decapsulate KEM ciphertext → shared secret.
	kemSS, err := cal.KEMDecapsulate(local.KEMdk, resp.KEMct)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: decapsulate: %w", err)
	}

	ss := deriveSessionSecret(kemSS, initNonce[:], resp.RespNonce[:])
	remoteAddr := pqc.PubkeyToAddress(resp.DSAPub)
	return &PQCSessionResult{
		SharedSecret:  ss,
		RemoteDSAPub:  resp.DSAPub,
		RemoteDSAAddr: remoteAddr,
		Verified:      verified,
	}, nil
}

func runPQCResponder(rw io.ReadWriter, local *PQCNodeKey, cal pqc.TieredCAL) (*PQCSessionResult, error) {
	// 1. Receive pqcInitMsg.
	var init pqcInitMsg
	if err := recvMsg(rw, &init); err != nil {
		return nil, err
	}
	if init.Version != pqcSessionVersion {
		return nil, fmt.Errorf("p2p pqc responder: unsupported version %d", init.Version)
	}

	// 2. Verify initiator's DSA signature.
	initSigInput := initSignInput(init.KEMek, init.Nonce[:])
	verified := cal.DSAVerify(pqc.TierConsensus, init.DSAPub, initSigInput, init.DSASig)

	// 3. Encapsulate → (ciphertext, shared secret).
	kemCt, kemSS, err := cal.KEMEncapsulate(init.KEMek)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc responder: encapsulate: %w", err)
	}

	// 4. Build and send pqcRespMsg.
	var respNonce [32]byte
	if _, err := rand.Read(respNonce[:]); err != nil {
		return nil, fmt.Errorf("p2p pqc responder: nonce: %w", err)
	}
	respSigInput := respSignInput(kemCt, init.Nonce[:], respNonce[:])
	respSig, err := cal.DSASign(pqc.TierConsensus, local.DSASecKey, respSigInput)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc responder: sign: %w", err)
	}
	respMsg := &pqcRespMsg{
		Version:  pqcSessionVersion,
		KEMct:    kemCt,
		DSAPub:   local.DSAPubKey,
		DSASig:   respSig,
		InitNonce: init.Nonce,
		RespNonce: respNonce,
	}
	if err := sendMsg(rw, respMsg); err != nil {
		return nil, err
	}

	ss := deriveSessionSecret(kemSS, init.Nonce[:], respNonce[:])
	remoteAddr := pqc.PubkeyToAddress(init.DSAPub)
	return &PQCSessionResult{
		SharedSecret:  ss,
		RemoteDSAPub:  init.DSAPub,
		RemoteDSAAddr: remoteAddr,
		Verified:      verified,
	}, nil
}
