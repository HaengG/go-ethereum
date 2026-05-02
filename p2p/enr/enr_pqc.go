package enr

import (
	"io"

	"github.com/ethereum/go-ethereum/rlp"
)

// PCDSAPK is the "pc-dsa-pk" ENR key.
// It holds the Keccak-256 hash of the node's ML-DSA TierConsensus public key
// (32 bytes), keeping the ENR within the 300-byte size limit.
// The full public key is exchanged during the PQC post-handshake session.
type PCDSAPK [32]byte

func (v PCDSAPK) ENRKey() string { return "pc-dsa-pk" }

// EncodeRLP implements rlp.Encoder.
func (v PCDSAPK) EncodeRLP(w io.Writer) error {
	return rlp.Encode(w, v[:])
}

// DecodeRLP implements rlp.Decoder.
func (v *PCDSAPK) DecodeRLP(s *rlp.Stream) error {
	b, err := s.Bytes()
	if err != nil {
		return err
	}
	if len(b) != 32 {
		return ErrInvalidSig // reuse: "invalid" record value
	}
	copy(v[:], b)
	return nil
}

// PCKEMVersion is the "pc-kem-v" ENR key.
// Advertises which ML-KEM profile the node supports (e.g., "PC-KEM-Session").
// Peers use this to select a compatible encapsulation key during the PQC
// post-handshake. Stored as a short ASCII string.
type PCKEMVersion string

func (v PCKEMVersion) ENRKey() string { return "pc-kem-v" }
