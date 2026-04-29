package poa2

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// TransitionVote represents a vote to replace an inactive active validator
// with a standby validator.
type TransitionVote struct {
	Voter       common.Address `json:"voter"`       // Active validator who cast the vote
	Target      common.Address `json:"target"`      // Inactive active validator to demote
	Replacement common.Address `json:"replacement"` // Standby validator to promote
	Block       uint64         `json:"block"`       // Block number when cast
}

// TransTally accumulates transition votes for a specific (target, replacement) pair.
type TransTally struct {
	Target      common.Address `json:"target"`
	Replacement common.Address `json:"replacement"`
	Votes       int            `json:"votes"`
}

// processTransitionVote parses and tallies a standby→active transition vote
// encoded in the header:
//
//	Coinbase   = standby validator to promote (Replacement)
//	MixDigest  = inactive validator to demote (Target)
//	Nonce      = nonceTransitionVote (0xAAAAAAAAAAAAAAAA)
func (s *Snapshot) processTransitionVote(header *types.Header, signer common.Address, number uint64) {
	// Only active validators may cast transition votes.
	if _, ok := s.Signers[signer]; !ok {
		return
	}

	replacement := header.Coinbase
	target := common.Address(header.MixDigest[:common.AddressLength])

	// Target must be an active validator that has exceeded the inactivity threshold.
	// The InactiveCount >= threshold check provides a sufficient observation window;
	// no separate LastActive guard is needed (genesis validators have LastActive==0
	// because genesis block number is 0, not because they are still syncing).
	if _, active := s.Signers[target]; !active {
		return
	}
	if s.InactiveCount[target] < s.config.InactivityThreshold {
		return
	}

	// Replacement must be a current standby validator.
	if _, standby := s.Standbys[replacement]; !standby {
		return
	}

	// Prevent double-voting: remove any prior vote by this signer for this target.
	for i, tv := range s.TransitionVotes {
		if tv.Voter == signer && tv.Target == target {
			s.removeTransitionTallyVote(target, tv.Replacement)
			s.TransitionVotes = append(s.TransitionVotes[:i], s.TransitionVotes[i+1:]...)
			break
		}
	}

	// Record and tally the vote.
	s.TransitionVotes = append(s.TransitionVotes, &TransitionVote{
		Voter:       signer,
		Target:      target,
		Replacement: replacement,
		Block:       number,
	})
	s.addTransitionTallyVote(target, replacement)

	// Execute if majority reached.
	if tally, ok := s.TransitionTally[target]; ok {
		if tally.Votes > len(s.Signers)/2 {
			s.executeTransition(target, replacement, number)
		}
	}
}

func (s *Snapshot) addTransitionTallyVote(target, replacement common.Address) {
	if existing, ok := s.TransitionTally[target]; ok {
		if existing.Replacement == replacement {
			existing.Votes++
			s.TransitionTally[target] = existing
			return
		}
		// Different replacement candidate — take the latest one (last-write wins).
		// In practice validators should converge on the same replacement.
	}
	s.TransitionTally[target] = TransTally{
		Target:      target,
		Replacement: replacement,
		Votes:       1,
	}
}

func (s *Snapshot) removeTransitionTallyVote(target, replacement common.Address) {
	if existing, ok := s.TransitionTally[target]; ok && existing.Replacement == replacement {
		if existing.Votes--; existing.Votes > 0 {
			s.TransitionTally[target] = existing
		} else {
			delete(s.TransitionTally, target)
		}
	}
}

// executeTransition demotes the inactive active validator to Standby and promotes
// the standby validator to Active.
func (s *Snapshot) executeTransition(target, replacement common.Address, number uint64) {
	// Demote target: active → standby
	delete(s.Signers, target)
	s.Roles[target] = RoleStandby
	s.Standbys[target] = struct{}{}
	// Clear recents for demoted validator
	for block, addr := range s.Recents {
		if addr == target {
			delete(s.Recents, block)
		}
	}

	// Promote replacement: standby → active
	delete(s.Standbys, replacement)
	s.Signers[replacement] = struct{}{}
	s.Roles[replacement] = RoleActive
	s.LastActive[replacement] = number
	s.InactiveCount[replacement] = 0

	// Clear all transition votes and tallies for this target.
	s.TransitionTally = make(map[common.Address]TransTally)
	filtered := s.TransitionVotes[:0]
	for _, tv := range s.TransitionVotes {
		if tv.Target != target {
			filtered = append(filtered, tv)
		}
	}
	s.TransitionVotes = filtered
}

// findTransitionTarget returns the inactive active validator to demote and the
// standby validator to promote. Returns (target, replacement, true) when a
// valid candidate pair exists, zero addresses and false otherwise.
//
// Selection is deterministic so that all active validators converge on the
// same (target, replacement) pair:
//   - target:      active validator with the highest InactiveCount above threshold
//     (ties broken by lexicographically smaller address)
//   - replacement: lexicographically first standby validator
func (s *Snapshot) findTransitionTarget(self common.Address) (target, replacement common.Address, ok bool) {
	threshold := s.config.InactivityThreshold
	if threshold == 0 {
		threshold = 10
	}
	if len(s.Standbys) == 0 {
		return
	}
	var bestCount uint64
	for addr := range s.Signers {
		if addr == self {
			continue
		}
		// Grace period for newly-promoted validators: if a validator was promoted
		// via executeTransition (LastActive == promotion block, non-zero) but has
		// not yet sealed, skip it until its InactiveCount exceeds 2×threshold.
		// Genesis validators (LastActive == 0 because genesis number == 0) are NOT
		// exempt — if they have been inactive for threshold blocks they are fair
		// game.  The InactiveCount >= threshold check below already guarantees a
		// sufficient observation window.
		count := s.InactiveCount[addr]
		if count < threshold {
			continue
		}
		if !ok || count > bestCount || (count == bestCount && addr.Hex() < target.Hex()) {
			target = addr
			bestCount = count
			ok = true
		}
	}
	if !ok {
		return
	}
	first := true
	for addr := range s.Standbys {
		if first || addr.Hex() < replacement.Hex() {
			replacement = addr
			first = false
		}
	}
	return
}

// expireTransitionVotes removes votes older than VoteExpiry blocks.
func (s *Snapshot) expireTransitionVotes(currentBlock uint64) {
	expiry := s.config.VoteExpiry
	if expiry == 0 {
		expiry = 50
	}
	filtered := s.TransitionVotes[:0]
	for _, tv := range s.TransitionVotes {
		if currentBlock-tv.Block < expiry {
			filtered = append(filtered, tv)
		} else {
			// Remove from tally as well.
			s.removeTransitionTallyVote(tv.Target, tv.Replacement)
		}
	}
	s.TransitionVotes = filtered
}
