package poa2

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"sort"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/params"
)

type sigLRU = lru.Cache[common.Hash, common.Address]

// Snapshot is the authorization state at a given point in the chain.
type Snapshot struct {
	config   *params.PoA2Config
	sigcache *sigLRU

	Number uint64      `json:"number"` // Block number of this snapshot
	Hash   common.Hash `json:"hash"`   // Block hash of this snapshot

	// Clique-compatible fields (active validator set only)
	Signers map[common.Address]struct{} `json:"signers"` // Active validators allowed to seal
	Recents map[uint64]common.Address   `json:"recents"` // Recent signers (spam protection)

	// Clique-compatible voting
	Votes []*Vote                  `json:"votes"` // Pending votes (chronological)
	Tally map[common.Address]Tally `json:"tally"` // Vote tallies

	// PoA² extensions
	Roles         map[common.Address]ValidatorRole `json:"roles"`         // All validators' roles
	Standbys      map[common.Address]struct{}      `json:"standbys"`      // Standby validator set
	LastActive    map[common.Address]uint64        `json:"lastActive"`    // Block# of last block produced
	InactiveCount map[common.Address]uint64        `json:"inactiveCount"` // Consecutive missed blocks

	// PQC: maps validator address → current ML-DSA public key (TierConsensus).
	// Populated as validators produce blocks; preserved across epochs.
	// Hex-encoded in JSON to survive marshal/unmarshal of []byte.
	ValidatorPubKeys map[common.Address][]byte `json:"validatorPubKeys"`

	// Standby→Active transition voting
	TransitionVotes []*TransitionVote             `json:"transitionVotes"` // Pending transition votes
	TransitionTally map[common.Address]TransTally `json:"transitionTally"` // Tallies by target address
}

// Vote represents a Clique-style add/remove signer vote.
type Vote struct {
	Signer    common.Address `json:"signer"`
	Block     uint64         `json:"block"`
	Address   common.Address `json:"address"`
	Authorize bool           `json:"authorize"`
}

// Tally is a simple vote count for Clique-style proposals.
type Tally struct {
	Authorize bool `json:"authorize"`
	Votes     int  `json:"votes"`
}

// newSnapshot creates a genesis or checkpoint snapshot with the provided validator entries.
func newSnapshot(config *params.PoA2Config, sigcache *sigLRU, number uint64, hash common.Hash, validators []ValidatorEntry) *Snapshot {
	snap := &Snapshot{
		config:           config,
		sigcache:         sigcache,
		Number:           number,
		Hash:             hash,
		Signers:          make(map[common.Address]struct{}),
		Recents:          make(map[uint64]common.Address),
		Tally:            make(map[common.Address]Tally),
		Roles:            make(map[common.Address]ValidatorRole),
		Standbys:         make(map[common.Address]struct{}),
		LastActive:       make(map[common.Address]uint64),
		InactiveCount:    make(map[common.Address]uint64),
		ValidatorPubKeys: make(map[common.Address][]byte),
		TransitionTally:  make(map[common.Address]TransTally),
	}
	for _, v := range validators {
		snap.Roles[v.Address] = v.Role
		switch v.Role {
		case RoleActive:
			snap.Signers[v.Address] = struct{}{}
			snap.LastActive[v.Address] = number
		case RoleStandby:
			snap.Standbys[v.Address] = struct{}{}
		}
	}
	return snap
}

// loadSnapshot loads a snapshot from the database.
func loadSnapshot(config *params.PoA2Config, sigcache *sigLRU, db ethdb.Database, hash common.Hash) (*Snapshot, error) {
	blob, err := db.Get(append(rawdb.Poa2SnapshotPrefix, hash[:]...))
	if err != nil {
		return nil, err
	}
	snap := new(Snapshot)
	if err := json.Unmarshal(blob, snap); err != nil {
		return nil, err
	}
	snap.config = config
	snap.sigcache = sigcache
	if snap.ValidatorPubKeys == nil {
		snap.ValidatorPubKeys = make(map[common.Address][]byte)
	}
	return snap, nil
}

// store persists the snapshot to the database.
func (s *Snapshot) store(db ethdb.Database) error {
	blob, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return db.Put(append(rawdb.Poa2SnapshotPrefix, s.Hash[:]...), blob)
}

// copy returns a deep copy of the snapshot.
func (s *Snapshot) copy() *Snapshot {
	cpy := &Snapshot{
		config:           s.config,
		sigcache:         s.sigcache,
		Number:           s.Number,
		Hash:             s.Hash,
		Signers:          maps.Clone(s.Signers),
		Recents:          maps.Clone(s.Recents),
		Votes:            slices.Clone(s.Votes),
		Tally:            maps.Clone(s.Tally),
		Roles:            maps.Clone(s.Roles),
		Standbys:         maps.Clone(s.Standbys),
		LastActive:       maps.Clone(s.LastActive),
		InactiveCount:    maps.Clone(s.InactiveCount),
		TransitionVotes:  slices.Clone(s.TransitionVotes),
		TransitionTally:  maps.Clone(s.TransitionTally),
		ValidatorPubKeys: make(map[common.Address][]byte, len(s.ValidatorPubKeys)),
	}
	for addr, pk := range s.ValidatorPubKeys {
		cpy.ValidatorPubKeys[addr] = common.CopyBytes(pk)
	}
	return cpy
}

// signers returns the sorted slice of active signers.
func (s *Snapshot) signers() []common.Address {
	addrs := make([]common.Address, 0, len(s.Signers))
	for addr := range s.Signers {
		addrs = append(addrs, addr)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return addrs[i].Hex() < addrs[j].Hex()
	})
	return addrs
}

// inturn returns whether the given signer is in-turn for the given block number.
func (s *Snapshot) inturn(number uint64, signer common.Address) bool {
	signers := s.signers()
	for i, addr := range signers {
		if addr == signer {
			return (number % uint64(len(signers))) == uint64(i)
		}
	}
	return false
}

// validVote reports whether voting for the given address/authorize pair makes sense.
func (s *Snapshot) validVote(address common.Address, authorize bool) bool {
	_, signer := s.Signers[address]
	return (signer && !authorize) || (!signer && authorize)
}

// castVote adds a vote to the Clique-style tally.
func (s *Snapshot) castVote(address common.Address, authorize bool) bool {
	if !s.validVote(address, authorize) {
		return false
	}
	if old, ok := s.Tally[address]; ok {
		old.Votes++
		s.Tally[address] = old
	} else {
		s.Tally[address] = Tally{Authorize: authorize, Votes: 1}
	}
	return true
}

// uncastVote removes a vote from the Clique-style tally.
func (s *Snapshot) uncastVote(address common.Address, authorize bool) bool {
	tally, ok := s.Tally[address]
	if !ok {
		return false
	}
	if tally.Authorize != authorize {
		return false
	}
	if tally.Votes--; tally.Votes > 0 {
		s.Tally[address] = tally
	} else {
		delete(s.Tally, address)
	}
	return true
}

// apply progresses the snapshot by applying a series of sequential headers.
func (s *Snapshot) apply(headers []*types.Header, chainCfg *params.ChainConfig) (*Snapshot, error) {
	if len(headers) == 0 {
		return s, nil
	}
	// Validate header sequence
	for i := 0; i < len(headers)-1; i++ {
		if headers[i+1].Number.Uint64() != headers[i].Number.Uint64()+1 {
			return nil, errInvalidVotingChain
		}
	}
	if headers[0].Number.Uint64() != s.Number+1 {
		return nil, errInvalidVotingChain
	}

	snap := s.copy()

	for _, header := range headers {
		number := header.Number.Uint64()

		// ── Epoch: reset votes and reload validator set from extra-data ──────
		if number%snap.config.Epoch == 0 {
			snap.Votes = nil
			snap.Tally = make(map[common.Address]Tally)
			snap.TransitionVotes = nil
			snap.TransitionTally = make(map[common.Address]TransTally)
			if err := snap.applyEpochValidators(header); err != nil {
				return nil, err
			}
		}

		// ── Spam protection: evict oldest recent signer ─────────────────────
		if limit := uint64(len(snap.Signers)/2 + 1); number >= limit {
			delete(snap.Recents, number-limit)
		}

		// ── Recover signer from header signature ─────────────────────────────
		var signer common.Address
		if isPQCSeal(header.Extra) {
			// PQC block: signer address derived from the embedded ML-DSA public key.
			// Signature was already verified in verifySeal; we just need the address.
			pubKey, _, err := ExtractPQCSeal(header.Extra)
			if err != nil {
				return nil, err
			}
			signer = pqc.PubkeyToAddress(pubKey)
			snap.ValidatorPubKeys[signer] = common.CopyBytes(pubKey)
		} else {
			if chainCfg != nil && params.PQCPhase(chainCfg.PQC, header.Number) >= params.PQCPhase2 {
				return nil, errClassicalSealForbidden
			}
			var err error
			signer, err = ecrecover(header, snap.sigcache)
			if err != nil {
				return nil, err
			}
		}

		// Allow standby signers during emergency mode.
		// Check both snapshot-based emergency AND block-marker-based emergency
		// (difficulty=3 + vanity[0]=0xEE).  The marker-based check is necessary
		// because time-based emergency detection (wall-clock stall) can produce
		// valid emergency blocks before the snapshot's InactiveCount reaches the
		// threshold.  This mirrors the same logic in verifySeal().
		markerEmergency := header.Difficulty != nil &&
			header.Difficulty.Cmp(emergencyDifficulty) == 0 &&
			isEmergencyHeader(header.Extra)
		_, standbySigner := snap.Standbys[signer]
		standbyEmergency := markerEmergency && standbySigner
		if _, active := snap.Signers[signer]; !active {
			emergency := snap.isEmergency()
			if !emergency && standbyEmergency {
				emergency = true
			}
			if !emergency {
				return nil, errUnauthorizedSigner
			}
			if !standbySigner {
				return nil, errUnauthorizedSigner
			}
		}
		if standbyEmergency {
			snap.markActiveSignersInactive(number)
		}
		snap.Recents[number] = signer

		// ── PoA²: activity tracking ──────────────────────────────────────────
		snap.LastActive[signer] = number
		snap.InactiveCount[signer] = 0
		for addr := range snap.Signers {
			if addr != signer {
				snap.InactiveCount[addr]++
			}
		}

		// ── Nonce-based vote dispatch ─────────────────────────────────────────
		nonce := header.Nonce
		switch {
		case nonce == nonceTransitionVote:
			snap.processTransitionVote(header, signer, number)
		case bytes.Equal(nonce[:], nonceAuthVote):
			snap.processCliqueVote(header, signer, true, number)
		case bytes.Equal(nonce[:], nonceDropVote):
			snap.processCliqueVote(header, signer, false, number)
		}

		// ── Expire old transition votes ───────────────────────────────────────
		snap.expireTransitionVotes(number)
	}

	snap.Number += uint64(len(headers))
	snap.Hash = headers[len(headers)-1].Hash()
	return snap, nil
}

// applyEpochValidators reloads the active/standby sets from the epoch block extra-data.
func (s *Snapshot) applyEpochValidators(header *types.Header) error {
	entries, err := DecodeEpochExtra(header.Extra)
	if err != nil {
		return err
	}
	// Reset all role maps
	s.Signers = make(map[common.Address]struct{})
	s.Standbys = make(map[common.Address]struct{})
	s.Roles = make(map[common.Address]ValidatorRole)

	for _, e := range entries {
		s.Roles[e.Address] = e.Role
		switch e.Role {
		case RoleActive:
			s.Signers[e.Address] = struct{}{}
		case RoleStandby:
			s.Standbys[e.Address] = struct{}{}
		}
	}
	return nil
}

// processCliqueVote handles standard add/remove signer votes.
func (s *Snapshot) processCliqueVote(header *types.Header, signer common.Address, authorize bool, number uint64) {
	candidate := header.Coinbase

	// Remove any old vote from this signer for this candidate
	for i, vote := range s.Votes {
		if vote.Signer == signer && vote.Address == candidate {
			s.uncastVote(vote.Address, vote.Authorize)
			s.Votes = append(s.Votes[:i], s.Votes[i+1:]...)
			break
		}
	}
	if s.castVote(candidate, authorize) {
		s.Votes = append(s.Votes, &Vote{
			Signer:    signer,
			Block:     number,
			Address:   candidate,
			Authorize: authorize,
		})
	}

	// Check for majority
	if tally := s.Tally[candidate]; tally.Votes > len(s.Signers)/2 {
		if tally.Authorize {
			s.Signers[candidate] = struct{}{}
			s.Roles[candidate] = RoleActive
			s.LastActive[candidate] = number
			s.InactiveCount[candidate] = 0
		} else {
			delete(s.Signers, candidate)
			delete(s.Roles, candidate)
			// Shift out recents
			for block, addr := range s.Recents {
				if addr == candidate {
					delete(s.Recents, block)
				}
			}
		}
		// Remove all votes related to this candidate
		for i := 0; i < len(s.Votes); i++ {
			if s.Votes[i].Address == candidate {
				s.uncastVote(s.Votes[i].Address, s.Votes[i].Authorize)
				s.Votes = append(s.Votes[:i], s.Votes[i+1:]...)
				i--
			}
		}
	}
}
