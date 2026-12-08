// Package p2p PQC session — post-RLPx quantum-safe session augmentation.
//
// Protocol (runs over the already-encrypted RLPx channel):
//
//	Initiator -> Responder: pqcInitMsg (ephemeral KEM key, identity, nonce, signature)
//	Responder -> Initiator: pqcRespMsg (KEM ciphertext, identity, nonces, signature)
//	Initiator -> Responder: pqcFinMsg (key confirmation MAC and transcript signature)
//
// Both sides derive separate session and confirmation keys with HKDF-SHA256
// from the ML-KEM shared secret and the channel-bound transcript hash.
// ML-DSA TierConsensus signatures authenticate the identities and transcript.
package p2p

import (
	"bytes"
	"crypto/hmac"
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
const pqcSessionVersion uint = 2

var (
	// ErrInvalidPeerSignature indicates the peer failed ML-DSA authentication.
	ErrInvalidPeerSignature = errors.New("p2p pqc: invalid peer signature")
	// ErrNonceMismatch indicates the response did not echo the initiator's nonce.
	ErrNonceMismatch = errors.New("p2p pqc: initiator nonce mismatch")
	// ErrPeerIdentityMismatch indicates the peer's DSA key differs from its ENR hash.
	ErrPeerIdentityMismatch = errors.New("p2p pqc: peer identity mismatch")
	// ErrSelfReflection indicates the peer presented the local node's identity.
	ErrSelfReflection = errors.New("p2p pqc: self reflection")
	// ErrKeyConfirmation indicates the peer failed to confirm the shared key.
	ErrKeyConfirmation = errors.New("p2p pqc: key confirmation failed")
	// ErrInvalidLocalKey indicates local DSA key material is missing.
	ErrInvalidLocalKey = errors.New("p2p pqc: invalid local key")
)

// PQCNodeKey holds the local node's PQC keys for P2P session negotiation.
type PQCNodeKey struct {
	// ML-DSA TierConsensus: used for node identity authentication.
	DSASecKey []byte
	DSAPubKey []byte

	// Legacy ML-KEM material. Protocol v2 generates ephemeral keys per handshake.
	KEMdk []byte // decapsulation key (private)
	KEMek []byte // encapsulation key (public, shared with peers)
}

// DSAPubKeyHash returns Keccak256(DSAPubKey) — the value stored in the ENR.
func (k *PQCNodeKey) DSAPubKeyHash() common.Hash {
	return pqc.PubkeyHash(k.DSAPubKey)
}

// PQCSessionResult holds the outcome of a successful PQC post-handshake.
type PQCSessionResult struct {
	SharedSecret  []byte         // 32-byte HKDF-derived session secret
	RemoteDSAPub  []byte         // peer's ML-DSA TierConsensus public key
	RemoteDSAAddr common.Address // pqc.PubkeyToAddress(RemoteDSAPub)
	Verified      bool           // true if peer's ML-DSA signature was valid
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
	DSASig  []byte   // signature over version, KEMek, DSAPub, Nonce and channel binding
}

// pqcRespMsg is sent by the handshake responder.
type pqcRespMsg struct {
	Version   uint
	KEMct     []byte   // ML-KEM ciphertext (encapsulation of initiator's KEMek)
	DSAPub    []byte   // ML-DSA TierConsensus public key
	InitNonce [32]byte // echo of initiator's nonce (binds response)
	RespNonce [32]byte // fresh responder nonce
	DSASig    []byte   // signature over the full handshake transcript
}

// pqcFinMsg confirms the shared key and authenticates the full transcript.
type pqcFinMsg struct {
	Version    uint
	ConfirmMAC []byte
	DSASig     []byte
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
	if size > 16<<10 { // 16 KiB pre-authentication cap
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
func initSignInput(version uint, ephKemEk, initDSAPub, initNonce, channelBinding []byte) []byte {
	return append([]byte("purechain-p2p-init-v2"), pqcTranscript(version, ephKemEk, initDSAPub, initNonce, channelBinding)...)
}

// respSignInput builds the canonical message the responder signs.
func respSignInput(version uint, ephKemEk, kemCt, initDSAPub, respDSAPub, initNonce, respNonce, channelBinding []byte) []byte {
	return append([]byte("purechain-p2p-resp-v2"), pqcTranscript(version, ephKemEk, kemCt, initDSAPub, respDSAPub, initNonce, respNonce, channelBinding)...)
}

// pqcTranscript encodes the version and uint32-length-prefixed fields.
func pqcTranscript(version uint, fields ...[]byte) []byte {
	buf := binary.BigEndian.AppendUint32(nil, uint32(version))
	for _, field := range fields {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(field)))
		buf = append(buf, field...)
	}
	return buf
}

// ── session secret derivation ─────────────────────────────────────────────────

// transcriptHash binds all negotiated fields and the RLPx channel context.
func transcriptHash(version uint, ephKemEk, kemCt, initDSAPub, respDSAPub, initNonce, respNonce, channelBinding []byte) []byte {
	h := sha256.Sum256(pqcTranscript(version, ephKemEk, kemCt, initDSAPub, respDSAPub, initNonce, respNonce, channelBinding))
	return h[:]
}

// deriveSessionSecret produces a 32-byte session key bound to the transcript.
func deriveSessionSecret(kemSS, transcriptHash []byte) []byte {
	return derivePQCKey(kemSS, transcriptHash, "purechain-p2p-pqc-v2-sess")
}

// derivePQCKey derives independent keys using distinct HKDF info labels.
func derivePQCKey(kemSS, transcriptHash []byte, info string) []byte {
	r := hkdf.New(sha256.New, kemSS, transcriptHash, []byte(info))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		panic("p2p pqc: hkdf: " + err.Error())
	}
	return out
}

func finSignInput(transcriptHash []byte) []byte {
	return append([]byte("purechain-p2p-fin-sig-v2"), transcriptHash...)
}

func finConfirmMAC(confirmKey, transcriptHash []byte) []byte {
	mac := hmac.New(sha256.New, confirmKey)
	mac.Write([]byte("purechain-p2p-fin-mac-v2"))
	mac.Write(transcriptHash)
	return mac.Sum(nil)
}

// ── handshake ─────────────────────────────────────────────────────────────────

// RunPQCHandshake performs the post-RLPx PQC session establishment.
// rw must be the established (encrypted) connection — typically the
// io.ReadWriter provided by rlpx.Conn after Handshake() completes.
// local is the node's PQC key material; cal defaults to pqc.Default if nil.
// The function is goroutine-safe: it only reads/writes to rw serially.
// This compatibility wrapper does not bind the peer identity or RLPx channel.
// Production callers MUST use RunPQCHandshakeBound with RLPx channel binding
// and the expected ENR peer hash.
func RunPQCHandshake(rw io.ReadWriter, local *PQCNodeKey, isInitiator bool, cal pqc.TieredCAL) (*PQCSessionResult, error) {
	return RunPQCHandshakeBound(rw, local, isInitiator, cal, nil, nil)
}

// RunPQCHandshakeWithPeer performs the handshake and, when provided, checks the
// peer's DSA public key against the expected hash from its authenticated ENR.
// This compatibility wrapper does not bind the RLPx channel. Production callers
// MUST use RunPQCHandshakeBound with RLPx channel binding and the expected ENR peer hash.
func RunPQCHandshakeWithPeer(rw io.ReadWriter, local *PQCNodeKey, isInitiator bool, cal pqc.TieredCAL, expectedPeerDSAPubHash *common.Hash) (*PQCSessionResult, error) {
	return RunPQCHandshakeBound(rw, local, isInitiator, cal, expectedPeerDSAPubHash, nil)
}

// RunPQCHandshakeBound performs the authenticated, channel-bound PQC handshake.
// rw must be an established encrypted RLPx connection. Production callers MUST
// pass the expected DSA key hash from that peer's authenticated ENR and a channel
// binding shared by both roles, such as an RLPx handshake hash or both RLPx node
// public keys in initiator/responder order. cal defaults to pqc.Default.
func RunPQCHandshakeBound(rw io.ReadWriter, local *PQCNodeKey, isInitiator bool, cal pqc.TieredCAL, expectedPeerDSAPubHash *common.Hash, channelBinding []byte) (*PQCSessionResult, error) {
	if local == nil || len(local.DSASecKey) == 0 || len(local.DSAPubKey) == 0 {
		return nil, ErrInvalidLocalKey
	}
	if cal == nil {
		cal = pqc.Default
	}
	if isInitiator {
		return runPQCInitiator(rw, local, cal, expectedPeerDSAPubHash, channelBinding)
	}
	return runPQCResponder(rw, local, cal, expectedPeerDSAPubHash, channelBinding)
}

func runPQCInitiator(rw io.ReadWriter, local *PQCNodeKey, cal pqc.TieredCAL, expectedPeerDSAPubHash *common.Hash, channelBinding []byte) (*PQCSessionResult, error) {
	// 1. Build and send pqcInitMsg.
	ephEk, ephDk, err := cal.KEMKeyGen()
	if err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: kem keygen: %w", err)
	}
	defer clear(ephDk)
	var initNonce [32]byte
	if _, err := rand.Read(initNonce[:]); err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: nonce: %w", err)
	}
	sigInput := initSignInput(pqcSessionVersion, ephEk, local.DSAPubKey, initNonce[:], channelBinding)
	sig, err := cal.DSASign(pqc.TierConsensus, local.DSASecKey, sigInput)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: sign: %w", err)
	}
	initMsg := &pqcInitMsg{
		Version: pqcSessionVersion,
		KEMek:   ephEk,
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
	if !bytes.Equal(resp.InitNonce[:], initNonce[:]) {
		return nil, ErrNonceMismatch
	}

	// 3. Verify responder's DSA signature.
	if bytes.Equal(resp.DSAPub, local.DSAPubKey) {
		return nil, ErrSelfReflection
	}
	respSigInput := respSignInput(resp.Version, ephEk, resp.KEMct, local.DSAPubKey, resp.DSAPub, initNonce[:], resp.RespNonce[:], channelBinding)
	if !cal.DSAVerify(pqc.TierConsensus, resp.DSAPub, respSigInput, resp.DSASig) {
		return nil, ErrInvalidPeerSignature
	}
	if expectedPeerDSAPubHash != nil && pqc.PubkeyHash(resp.DSAPub) != *expectedPeerDSAPubHash {
		return nil, ErrPeerIdentityMismatch
	}

	// 4. Decapsulate KEM ciphertext → shared secret.
	kemSS, err := cal.KEMDecapsulate(ephDk, resp.KEMct)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc initiator: decapsulate: %w", err)
	}

	defer clear(kemSS)
	th := transcriptHash(resp.Version, ephEk, resp.KEMct, local.DSAPubKey, resp.DSAPub, initNonce[:], resp.RespNonce[:], channelBinding)
	ss := deriveSessionSecret(kemSS, th)
	confirmKey := derivePQCKey(kemSS, th, "purechain-p2p-pqc-v2-conf")
	defer clear(confirmKey)
	clear(kemSS)
	clear(ephDk)

	// 5. Authenticate the complete transcript and confirm the shared key.
	finSig, err := cal.DSASign(pqc.TierConsensus, local.DSASecKey, finSignInput(th))
	if err != nil {
		clear(ss)
		return nil, fmt.Errorf("p2p pqc initiator: finish sign: %w", err)
	}
	if err := sendMsg(rw, &pqcFinMsg{Version: pqcSessionVersion, ConfirmMAC: finConfirmMAC(confirmKey, th), DSASig: finSig}); err != nil {
		clear(ss)
		return nil, err
	}
	remoteAddr := pqc.PubkeyToAddress(resp.DSAPub)
	return &PQCSessionResult{
		SharedSecret:  ss,
		RemoteDSAPub:  resp.DSAPub,
		RemoteDSAAddr: remoteAddr,
		Verified:      true,
	}, nil
}

func runPQCResponder(rw io.ReadWriter, local *PQCNodeKey, cal pqc.TieredCAL, expectedPeerDSAPubHash *common.Hash, channelBinding []byte) (*PQCSessionResult, error) {
	// 1. Receive pqcInitMsg.
	var init pqcInitMsg
	if err := recvMsg(rw, &init); err != nil {
		return nil, err
	}
	if init.Version != pqcSessionVersion {
		return nil, fmt.Errorf("p2p pqc responder: unsupported version %d", init.Version)
	}

	// 2. Verify initiator's DSA signature.
	if bytes.Equal(init.DSAPub, local.DSAPubKey) {
		return nil, ErrSelfReflection
	}
	initSigInput := initSignInput(init.Version, init.KEMek, init.DSAPub, init.Nonce[:], channelBinding)
	if !cal.DSAVerify(pqc.TierConsensus, init.DSAPub, initSigInput, init.DSASig) {
		return nil, ErrInvalidPeerSignature
	}
	if expectedPeerDSAPubHash != nil && pqc.PubkeyHash(init.DSAPub) != *expectedPeerDSAPubHash {
		return nil, ErrPeerIdentityMismatch
	}

	// 3. Encapsulate → (ciphertext, shared secret).
	kemCt, kemSS, err := cal.KEMEncapsulate(init.KEMek)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc responder: encapsulate: %w", err)
	}
	defer clear(kemSS)

	// 4. Build and send pqcRespMsg.
	var respNonce [32]byte
	if _, err := rand.Read(respNonce[:]); err != nil {
		return nil, fmt.Errorf("p2p pqc responder: nonce: %w", err)
	}
	respSigInput := respSignInput(pqcSessionVersion, init.KEMek, kemCt, init.DSAPub, local.DSAPubKey, init.Nonce[:], respNonce[:], channelBinding)
	respSig, err := cal.DSASign(pqc.TierConsensus, local.DSASecKey, respSigInput)
	if err != nil {
		return nil, fmt.Errorf("p2p pqc responder: sign: %w", err)
	}
	respMsg := &pqcRespMsg{
		Version:   pqcSessionVersion,
		KEMct:     kemCt,
		DSAPub:    local.DSAPubKey,
		DSASig:    respSig,
		InitNonce: init.Nonce,
		RespNonce: respNonce,
	}
	if err := sendMsg(rw, respMsg); err != nil {
		return nil, err
	}

	th := transcriptHash(pqcSessionVersion, init.KEMek, kemCt, init.DSAPub, local.DSAPubKey, init.Nonce[:], respNonce[:], channelBinding)
	confirmKey := derivePQCKey(kemSS, th, "purechain-p2p-pqc-v2-conf")
	defer clear(confirmKey)

	// 5. Require explicit key confirmation and a fresh transcript signature.
	var fin pqcFinMsg
	if err := recvMsg(rw, &fin); err != nil {
		return nil, err
	}
	if fin.Version != pqcSessionVersion {
		return nil, fmt.Errorf("p2p pqc responder: unsupported finish version %d", fin.Version)
	}
	if !hmac.Equal(fin.ConfirmMAC, finConfirmMAC(confirmKey, th)) {
		return nil, ErrKeyConfirmation
	}
	if !cal.DSAVerify(pqc.TierConsensus, init.DSAPub, finSignInput(th), fin.DSASig) {
		return nil, ErrInvalidPeerSignature
	}
	ss := deriveSessionSecret(kemSS, th)
	remoteAddr := pqc.PubkeyToAddress(init.DSAPub)
	return &PQCSessionResult{
		SharedSecret:  ss,
		RemoteDSAPub:  init.DSAPub,
		RemoteDSAAddr: remoteAddr,
		Verified:      true,
	}, nil
}
