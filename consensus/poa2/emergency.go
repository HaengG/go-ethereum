package poa2

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
)

// emergencyDifficulty is the block difficulty used for emergency blocks produced
// by standby validators.  It is distinct from diffInTurn (2) and diffNoTurn (1)
// so that emergency blocks are identifiable by their difficulty.
var emergencyDifficulty = big.NewInt(0).SetInt64(3)

// emergencyVanityMarker is written into byte 0 of the vanity field of an
// emergency block, allowing light clients to identify emergency sealing without
// parsing difficulty.
const emergencyVanityMarker = byte(0xEE)

// isEmergency reports whether the snapshot is in emergency mode, i.e. more than
// half of the active validators have missed enough blocks to be considered inactive.
// Validators that have never sealed (LastActive == 0) are in the initial sync grace
// period and are excluded — they may not have had a chance to participate yet.
func (s *Snapshot) isEmergency() bool {
	threshold := s.config.InactivityThreshold
	if threshold == 0 {
		threshold = 10
	}
	inactive := 0
	for addr := range s.Signers {
		if s.LastActive[addr] == 0 {
			continue
		}
		if s.InactiveCount[addr] >= threshold {
			inactive++
		}
	}
	return inactive > len(s.Signers)/2
}

// emergencySigners returns the set of validators that may seal blocks during
// emergency mode: the standby set.
func (s *Snapshot) emergencySigners() map[common.Address]struct{} {
	result := make(map[common.Address]struct{}, len(s.Standbys))
	for addr := range s.Standbys {
		result[addr] = struct{}{}
	}
	return result
}

// markEmergencyVanity sets byte 0 of a 32-byte vanity slice to emergencyVanityMarker.
func markEmergencyVanity(vanity []byte) []byte {
	out := make([]byte, extraVanity)
	copy(out, vanity)
	if len(out) > 0 {
		out[0] = emergencyVanityMarker
	}
	return out
}

// isEmergencyHeader reports whether a block's extra-data vanity carries the
// emergency marker.
func isEmergencyHeader(extra []byte) bool {
	return len(extra) >= 1 && extra[0] == emergencyVanityMarker
}
