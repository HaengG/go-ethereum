// Package poa2 implements the PoA² (Proof-of-Authority Squared) consensus engine
// for PureChain.  It extends the Clique sealing pattern with:
//   - Active / Standby / Redundant validator roles
//   - Inactivity-driven standby→active promotion voting
//   - Emergency mode when a majority of active validators go down
//   - SAM+ (Smart Auto Mining Plus) native auto-mining controller
package poa2

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/keccak"
	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
)

const (
	checkpointInterval = 1024 // blocks between snapshot disk-saves
	inmemorySnapshots  = 128  // recent snapshots kept in memory
	inmemorySignatures = 4096 // recent signatures kept in memory
)

var (
	// nonceAuthVote and nonceDropVote are Clique-compatible vote nonces.
	nonceAuthVote = hexutil.MustDecode("0xffffffffffffffff")
	nonceDropVote = hexutil.MustDecode("0x0000000000000000")

	// nonceTransitionVote signals a standby→active transition vote.
	nonceTransitionVote = types.BlockNonce{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}

	uncleHash = types.CalcUncleHash(nil) // always Keccak256(RLP([]))

	diffInTurn = big.NewInt(2) // in-turn signer difficulty
	diffNoTurn = big.NewInt(1) // out-of-turn signer difficulty
)

// SignerFn is a function that signs a hash on behalf of the given account.
// In Phase 1 it wraps ECDSA signing; in Phase 2 it will wrap ML-DSA.
type SignerFn func(account accounts.Account, mimeType string, data []byte) ([]byte, error)

// PeerCountFn returns the current number of connected peers.
type PeerCountFn func() int

// PoA2 is the PureChain proof-of-authority consensus engine.
type PoA2 struct {
	config *params.PoA2Config
	db     ethdb.Database

	recents    *lru.Cache[common.Hash, *Snapshot]
	signatures *sigLRU

	proposals map[common.Address]bool // pending Clique-style add/remove proposals
	signer    common.Address          // address of the ECDSA signing key
	signFn    SignerFn                // ECDSA signing function set by Authorize()

	// PQC signing fields (set by AuthorizeMLDSA; nil/zero in ECDSA mode)
	pqcSecKey []byte          // ML-DSA TierConsensus secret key
	pqcPubKey []byte          // corresponding public key
	pqcSigner common.Address  // pqc.PubkeyToAddress(pqcPubKey)
	pqcCAL    pqc.TieredCAL   // PQC operations (defaults to pqc.Default)

	sam              *SAMController    // SAM+ auto-mining controller (nil if disabled)
	peerCountFn      PeerCountFn       // returns connected peer count (nil → skip check)
	blockBroadcastFn func(*types.Block) // broadcasts sealed block to peers

	closeCh chan struct{}  // closed by Close() to stop background goroutines
	wg      sync.WaitGroup

	// soloMode is set when errRecentlySigned fires but the chain head hasn't
	// advanced (all other validators stopped).  The next Seal() call skips
	// the spam-protection window so the chain can keep moving.
	soloMode bool

	lock sync.RWMutex
}

// SetPeerCountFn injects a function that returns the current peer count.
func (p *PoA2) SetPeerCountFn(fn PeerCountFn) {
	p.lock.Lock()
	defer p.lock.Unlock()
	p.peerCountFn = fn
}

// SetBlockBroadcastFn injects a function that broadcasts a sealed block to peers.
func (p *PoA2) SetBlockBroadcastFn(fn func(*types.Block)) {
	p.lock.Lock()
	defer p.lock.Unlock()
	p.blockBroadcastFn = fn
}

// New creates a PoA2 engine with default configuration values filled in.
func New(config *params.PoA2Config, db ethdb.Database) *PoA2 {
	cfg := *config
	if cfg.Period == 0 {
		cfg.Period = 1
	}
	if cfg.Epoch == 0 {
		cfg.Epoch = 30000
	}
	if cfg.InactivityThreshold == 0 {
		cfg.InactivityThreshold = 10
	}
	if cfg.VoteExpiry == 0 {
		cfg.VoteExpiry = 50
	}
	if cfg.EmergencyThreshold == 0 {
		cfg.EmergencyThreshold = 2
	}
	if cfg.SAMCooldown == 0 {
		cfg.SAMCooldown = 10
	}

	p := &PoA2{
		config:     &cfg,
		db:         db,
		recents:    lru.NewCache[common.Hash, *Snapshot](inmemorySnapshots),
		signatures: lru.NewCache[common.Hash, common.Address](inmemorySignatures),
		proposals:  make(map[common.Address]bool),
		closeCh:    make(chan struct{}),
	}
	if cfg.SAMEnabled {
		p.sam = newSAMController(cfg.SAMCooldown)
	}
	return p
}

// Authorize injects the ECDSA signing key into the engine so it can seal blocks.
func (p *PoA2) Authorize(signer common.Address, signFn SignerFn) {
	p.lock.Lock()
	defer p.lock.Unlock()
	p.signer = signer
	p.signFn = signFn
}

// AuthorizeMLDSA puts the engine in PQC mode.
// It derives the public key and validator address from secKey, then stores
// them so Seal() can produce ML-DSA-sealed blocks and verifySeal() can
// accept them.  cal defaults to pqc.Default if nil.
func (p *PoA2) AuthorizeMLDSA(secKey []byte, cal pqc.TieredCAL) error {
	if cal == nil {
		cal = pqc.Default
	}
	pubKey, err := cal.DSAPublicFromSecret(pqc.TierConsensus, secKey)
	if err != nil {
		return fmt.Errorf("poa2: derive pqc pubkey: %w", err)
	}
	addr := pqc.PubkeyToAddress(pubKey)
	p.lock.Lock()
	defer p.lock.Unlock()
	p.pqcSecKey = make([]byte, len(secKey))
	copy(p.pqcSecKey, secKey)
	p.pqcPubKey = pubKey
	p.pqcSigner = addr
	p.pqcCAL = cal
	return nil
}

// isPQCMode reports whether the engine is in ML-DSA sealing mode.
func (p *PoA2) isPQCMode() bool {
	p.lock.RLock()
	defer p.lock.RUnlock()
	return len(p.pqcSecKey) > 0
}

// activeSigner returns the current sealing address (PQC or ECDSA).
func (p *PoA2) activeSigner() common.Address {
	p.lock.RLock()
	defer p.lock.RUnlock()
	if len(p.pqcSecKey) > 0 {
		return p.pqcSigner
	}
	return p.signer
}

// Author implements consensus.Engine: recovers the validator address from the
// signature in the header's extra-data.
func (p *PoA2) Author(header *types.Header) (common.Address, error) {
	if isPQCSeal(header.Extra) {
		pubKey, _, err := ExtractPQCSeal(header.Extra)
		if err != nil {
			return common.Address{}, err
		}
		return pqc.PubkeyToAddress(pubKey), nil
	}
	return ecrecover(header, p.signatures)
}

// VerifyHeader implements consensus.Engine.
func (p *PoA2) VerifyHeader(chain consensus.ChainHeaderReader, header *types.Header) error {
	return p.verifyHeader(chain, header, nil)
}

// VerifyHeaders implements consensus.Engine.
func (p *PoA2) VerifyHeaders(chain consensus.ChainHeaderReader, headers []*types.Header) (chan<- struct{}, <-chan error) {
	abort := make(chan struct{})
	results := make(chan error, len(headers))
	go func() {
		for i, h := range headers {
			err := p.verifyHeader(chain, h, headers[:i])
			select {
			case <-abort:
				return
			case results <- err:
			}
		}
	}()
	return abort, results
}

// VerifyUncles implements consensus.Engine: PoA chains have no uncles.
func (p *PoA2) VerifyUncles(_ consensus.ChainReader, block *types.Block) error {
	if len(block.Uncles()) > 0 {
		return errors.New("uncles not allowed in PoA² chain")
	}
	return nil
}

// verifyHeader performs all header checks that don't require parent access.
func (p *PoA2) verifyHeader(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header) error {
	if header.Number == nil {
		return errUnknownBlock
	}
	number := header.Number.Uint64()

	if header.Time > uint64(time.Now().Unix()+15) {
		return consensus.ErrFutureBlock
	}

	checkpoint := (number % p.config.Epoch) == 0

	// Checkpoint blocks must have zero coinbase (no vote) unless transition vote
	if checkpoint && header.Coinbase != (common.Address{}) {
		nonce := header.Nonce
		if nonce != nonceTransitionVote {
			return errInvalidCheckpointBeneficiary
		}
	}

	// Validate nonce — must be one of the recognised values
	nonce := header.Nonce
	if nonce != (types.BlockNonce{}) && // not zero drop-vote
		!bytes.Equal(nonce[:], nonceAuthVote) &&
		nonce != nonceTransitionVote {
		return errInvalidVote
	}
	if checkpoint && nonce != (types.BlockNonce{}) && !bytes.Equal(nonce[:], nonceDropVote) {
		return errInvalidCheckpointVote
	}

	// Validate extra-data structure
	if len(header.Extra) < extraVanity {
		return errMissingVanity
	}
	if len(header.Extra) < extraVanity+extraSeal {
		return errMissingSignature
	}
	bodyLen := validatorBodyLen(header.Extra)
	if !checkpoint && bodyLen != 0 {
		// Transition votes may carry a non-zero MixDigest but not validator list
		return errExtraValidators
	}
	if checkpoint && bodyLen%validatorEntrySize != 0 {
		return errInvalidCheckpointValidators
	}

	// MixDigest must be zero except on transition vote blocks
	if header.MixDigest != (common.Hash{}) && nonce != nonceTransitionVote {
		return errInvalidMixDigest
	}

	if header.UncleHash != uncleHash {
		return errInvalidUncleHash
	}

	// Validate difficulty
	if number > 0 {
		d := header.Difficulty
		if d == nil {
			return errInvalidDifficulty
		}
		if d.Cmp(diffInTurn) != 0 && d.Cmp(diffNoTurn) != 0 && d.Cmp(emergencyDifficulty) != 0 {
			return errInvalidDifficulty
		}
	}

	if header.GasLimit > params.MaxGasLimit {
		return fmt.Errorf("invalid gasLimit: have %v, max %v", header.GasLimit, params.MaxGasLimit)
	}

	// PoA2 does not support post-merge beacon protocol fields
	if header.WithdrawalsHash != nil {
		return fmt.Errorf("unexpected withdrawalsHash: have %x, want nil", header.WithdrawalsHash)
	}
	if header.ExcessBlobGas != nil {
		return fmt.Errorf("unexpected excessBlobGas: have %d, want nil", *header.ExcessBlobGas)
	}
	if header.BlobGasUsed != nil {
		return fmt.Errorf("unexpected blobGasUsed: have %d, want nil", *header.BlobGasUsed)
	}
	if header.ParentBeaconRoot != nil {
		return fmt.Errorf("unexpected parentBeaconRoot: have %x, want nil", *header.ParentBeaconRoot)
	}

	return p.verifyCascadingFields(chain, header, parents)
}

// verifyCascadingFields checks header fields that depend on the parent.
func (p *PoA2) verifyCascadingFields(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header) error {
	number := header.Number.Uint64()
	if number == 0 {
		return nil
	}

	var parent *types.Header
	if len(parents) > 0 {
		parent = parents[len(parents)-1]
	} else {
		parent = chain.GetHeader(header.ParentHash, number-1)
	}
	if parent == nil || parent.Number.Uint64() != number-1 || parent.Hash() != header.ParentHash {
		return consensus.ErrUnknownAncestor
	}
	if parent.Time+p.config.Period > header.Time {
		return errInvalidTimestamp
	}
	if header.GasUsed > header.GasLimit {
		return fmt.Errorf("invalid gasUsed: have %d, gasLimit %d", header.GasUsed, header.GasLimit)
	}
	if chain.Config().IsLondon(header.Number) {
		if err := eip1559.VerifyEIP1559Header(chain.Config(), parent, header); err != nil {
			return err
		}
	} else if header.BaseFee != nil {
		return fmt.Errorf("invalid baseFee before London fork: have %d, want nil", header.BaseFee)
	}

	snap, err := p.snapshot(chain, number-1, header.ParentHash, parents)
	if err != nil {
		return err
	}

	// Verify validator list in checkpoint blocks
	if number%p.config.Epoch == 0 {
		validators := snap.signers()
		standbys := make([]common.Address, 0, len(snap.Standbys))
		for addr := range snap.Standbys {
			standbys = append(standbys, addr)
		}
		// Build expected entries
		expected := make([]ValidatorEntry, 0, len(validators)+len(standbys))
		for _, addr := range validators {
			expected = append(expected, ValidatorEntry{Address: addr, Role: RoleActive})
		}
		for _, addr := range standbys {
			expected = append(expected, ValidatorEntry{Address: addr, Role: RoleStandby})
		}
		sealSize := detectSealSize(header.Extra)
		var want []byte
		if sealSize == pqcConsensusSealSize {
			want = EncodeEpochExtraPQC(header.Extra[:extraVanity], expected)
			want = want[:len(want)-pqcConsensusSealSize]
		} else {
			want = EncodeEpochExtra(header.Extra[:extraVanity], expected)
			want = want[:len(want)-extraSeal]
		}
		have := header.Extra[extraVanity : len(header.Extra)-sealSize]
		if !bytes.Equal(have, want[extraVanity:]) {
			return errMismatchingCheckpointValidators
		}
	}

	return p.verifySeal(snap, header)
}

// verifySeal checks the cryptographic signature and validates sealer eligibility.
func (p *PoA2) verifySeal(snap *Snapshot, header *types.Header) error {
	number := header.Number.Uint64()
	if number == 0 {
		return errUnknownBlock
	}

	// Dispatch to PQC verification when the block carries an ML-DSA seal.
	if isPQCSeal(header.Extra) {
		return p.verifyPQCSeal(snap, header)
	}

	signer, err := ecrecover(header, p.signatures)
	if err != nil {
		return err
	}

	emergency := snap.isEmergency()

	// Accept emergency blocks from standby validators when the block itself
	// carries the emergency marker (difficulty=3 + vanity[0]=0xEE).  This
	// covers the time-based emergency case where the snapshot's InactiveCount
	// hasn't reached the threshold (because no new blocks were produced to
	// increment it), but the standby correctly detected a chain stall and
	// sealed a block.
	if !emergency && header.Difficulty.Cmp(emergencyDifficulty) == 0 && isEmergencyHeader(header.Extra) {
		if _, standby := snap.Standbys[signer]; standby {
			emergency = true
		}
	}

	if _, active := snap.Signers[signer]; !active {
		if !emergency {
			return errUnauthorizedSigner
		}
		if _, standby := snap.Standbys[signer]; !standby {
			return errUnauthorizedSigner
		}
	}

	// Spam protection: active validators can't sign two consecutive windows.
	// Skip when:
	//   (a) soloMode is set — we waited a full period with no other validator sealing
	//   (b) no other validator appears in the recent window — bootstrap / solo-recovery
	// Both conditions indicate this node is the sole active signer; enforcing the
	// gap would stall the chain permanently.
	if !emergency {
		p.lock.RLock()
		solo := p.soloMode
		p.lock.RUnlock()
		if !solo {
			hasOtherRecent := false
			for _, addr := range snap.Recents {
				if addr != signer {
					hasOtherRecent = true
					break
				}
			}
			if hasOtherRecent {
				for seen, recent := range snap.Recents {
					if recent == signer {
						if limit := uint64(len(snap.Signers)/2 + 1); seen > number-limit {
							return errRecentlySigned
						}
					}
				}
			}
		}
	}

	// Difficulty check
	if emergency {
		if header.Difficulty.Cmp(emergencyDifficulty) != 0 {
			return errWrongDifficulty
		}
	} else {
		inturn := snap.inturn(number, signer)
		if inturn && header.Difficulty.Cmp(diffInTurn) != 0 {
			return errWrongDifficulty
		}
		if !inturn && header.Difficulty.Cmp(diffNoTurn) != 0 {
			return errWrongDifficulty
		}
	}
	return nil
}

// verifyPQCSeal verifies an ML-DSA-sealed block header and checks sealer eligibility.
func (p *PoA2) verifyPQCSeal(snap *Snapshot, header *types.Header) error {
	number := header.Number.Uint64()

	pubKey, sig, err := ExtractPQCSeal(header.Extra)
	if err != nil {
		return err
	}

	// Verify the ML-DSA signature.
	sealHash := PQCSealHash(header)
	cal := p.pqcCAL
	if cal == nil {
		cal = pqc.Default
	}
	if !cal.DSAVerify(pqc.TierConsensus, pubKey, sealHash.Bytes(), sig) {
		return errInvalidPQCSeal
	}

	signer := pqc.PubkeyToAddress(pubKey)
	emergency := snap.isEmergency()

	// Store the extracted public key in ValidatorPubKeys map for later use
	if snap.ValidatorPubKeys == nil {
		snap.ValidatorPubKeys = make(map[common.Address][]byte)
	}
	snap.ValidatorPubKeys[signer] = common.CopyBytes(pubKey)

	if !emergency && header.Difficulty.Cmp(emergencyDifficulty) == 0 && isEmergencyHeader(header.Extra) {
		if _, standby := snap.Standbys[signer]; standby {
			emergency = true
		}
	}

	if _, active := snap.Signers[signer]; !active {
		if !emergency {
			return errUnauthorizedSigner
		}
		if _, standby := snap.Standbys[signer]; !standby {
			return errUnauthorizedSigner
		}
	}

	// Spam-protection (same logic as ECDSA path).
	if !emergency {
		p.lock.RLock()
		solo := p.soloMode
		p.lock.RUnlock()
		if !solo {
			hasOtherRecent := false
			for _, addr := range snap.Recents {
				if addr != signer {
					hasOtherRecent = true
					break
				}
			}
			if hasOtherRecent {
				for seen, recent := range snap.Recents {
					if recent == signer {
						if limit := uint64(len(snap.Signers)/2 + 1); seen > number-limit {
							return errRecentlySigned
						}
					}
				}
			}
		}
	}

	// Difficulty check.
	if emergency {
		if header.Difficulty.Cmp(emergencyDifficulty) != 0 {
			return errWrongDifficulty
		}
	} else {
		inturn := snap.inturn(number, signer)
		if inturn && header.Difficulty.Cmp(diffInTurn) != 0 {
			return errWrongDifficulty
		}
		if !inturn && header.Difficulty.Cmp(diffNoTurn) != 0 {
			return errWrongDifficulty
		}
	}
	return nil
}

// PQCSealHash returns the hash of a block header for ML-DSA signing
// (strips the entire PQC seal — pubkey+sig — from the extra-data tail).
func PQCSealHash(header *types.Header) (hash common.Hash) {
	hasher := keccak.NewLegacyKeccak256()
	encodePQCSigHeader(hasher, header)
	hasher.(crypto.KeccakState).Read(hash[:])
	return hash
}

// encodePQCSigHeader RLP-encodes the header stripping the PQC seal bytes from Extra.
func encodePQCSigHeader(w io.Writer, header *types.Header) {
	enc := []interface{}{
		header.ParentHash,
		header.UncleHash,
		header.Coinbase,
		header.Root,
		header.TxHash,
		header.ReceiptHash,
		header.Bloom,
		header.Difficulty,
		header.Number,
		header.GasLimit,
		header.GasUsed,
		header.Time,
		header.Extra[:len(header.Extra)-pqcConsensusSealSize],
		header.MixDigest,
		header.Nonce,
	}
	if header.BaseFee != nil {
		enc = append(enc, header.BaseFee)
	}
	if err := rlp.Encode(w, enc); err != nil {
		panic("poa2: can't encode pqc: " + err.Error())
	}
}

// Prepare implements consensus.Engine: initialises all consensus-specific
// fields of a new block header.
func (p *PoA2) Prepare(chain consensus.ChainHeaderReader, header *types.Header) error {
	header.Coinbase = common.Address{}
	header.Nonce = types.BlockNonce{}

	number := header.Number.Uint64()
	snap, err := p.snapshot(chain, number-1, header.ParentHash, nil)
	if err != nil {
		return err
	}

	signer := p.activeSigner()

	// Determine emergency state: snapshot-based OR time-based (chain stall).
	// Guard: skip time-based check on young chains to avoid genesis false positive.
	isEmg := snap.isEmergency()
	if !isEmg && number > uint64(snap.config.InactivityThreshold) {
		if _, isStandby := snap.Standbys[signer]; isStandby {
			threshold := snap.config.InactivityThreshold
			if threshold == 0 {
				threshold = 10
			}
			parent := chain.GetHeaderByNumber(number - 1)
			if parent != nil {
				stallSec := threshold * snap.config.Period
				chainAge := uint64(time.Now().Unix()) - parent.Time
				if chainAge >= stallSec {
					isEmg = true
				}
			}
		}
	}

	if isEmg {
		// Emergency block: set special difficulty and record the sealer in Coinbase
		// so the block's miner field correctly identifies who produced this block.
		header.Difficulty = new(big.Int).Set(emergencyDifficulty)
		header.Coinbase = signer
	} else {
		if number%p.config.Epoch != 0 {
			// Transition vote takes priority: if any active validator has exceeded
			// the inactivity threshold, embed a standby→active promotion vote.
			if target, repl, hasVote := snap.findTransitionTarget(signer); hasVote {
				header.Nonce = nonceTransitionVote
				header.Coinbase = repl
				copy(header.MixDigest[:common.AddressLength], target[:])
			} else {
				// Fall back to Clique-style governance proposal vote.
				p.lock.RLock()
				addresses := make([]common.Address, 0, len(p.proposals))
				for addr, auth := range p.proposals {
					if snap.validVote(addr, auth) {
						addresses = append(addresses, addr)
					}
				}
				if len(addresses) > 0 {
					header.Coinbase = addresses[rand.Intn(len(addresses))]
					if p.proposals[header.Coinbase] {
						copy(header.Nonce[:], nonceAuthVote)
					} else {
						copy(header.Nonce[:], nonceDropVote)
					}
				}
				p.lock.RUnlock()
			}
		}
		header.Difficulty = calcDifficulty(snap, signer)
	}

	// Build extra-data
	vanity := make([]byte, extraVanity)
	if len(header.Extra) >= extraVanity {
		copy(vanity, header.Extra[:extraVanity])
	}

	if isEmg {
		vanity = markEmergencyVanity(vanity)
	}

	if number%p.config.Epoch == 0 {
		entries := buildValidatorEntries(snap)
		if p.isPQCMode() {
			header.Extra = EncodeEpochExtraPQC(vanity, entries)
		} else {
			header.Extra = EncodeEpochExtra(vanity, entries)
		}
	} else {
		if p.isPQCMode() {
			header.Extra = EncodeNonEpochExtraPQC(vanity)
		} else {
			header.Extra = EncodeNonEpochExtra(vanity)
		}
	}

	// MixDigest encodes the target validator address for transition vote blocks;
	// zero for all other blocks.
	if header.Nonce != nonceTransitionVote {
		header.MixDigest = common.Hash{}
	}

	parent := chain.GetHeader(header.ParentHash, number-1)
	if parent == nil {
		return consensus.ErrUnknownAncestor
	}
	header.Time = parent.Time + p.config.Period
	if header.Time < uint64(time.Now().Unix()) {
		header.Time = uint64(time.Now().Unix())
	}
	return nil
}

// buildValidatorEntries creates a sorted ValidatorEntry slice from the snapshot.
func buildValidatorEntries(snap *Snapshot) []ValidatorEntry {
	entries := make([]ValidatorEntry, 0, len(snap.Roles))
	for addr, role := range snap.Roles {
		if role == RoleActive || role == RoleStandby {
			entries = append(entries, ValidatorEntry{Address: addr, Role: role})
		}
	}
	// Deterministic order: active first, then standby, alphabetical within each
	sortValidatorEntries(entries)
	return entries
}

func sortValidatorEntries(entries []ValidatorEntry) {
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			less := false
			if entries[i].Role != entries[j].Role {
				less = entries[i].Role < entries[j].Role
			} else {
				less = bytes.Compare(entries[i].Address[:], entries[j].Address[:]) < 0
			}
			if !less {
				entries[i], entries[j] = entries[j], entries[i]
			}
		}
	}
}

// Finalize implements consensus.Engine: no block rewards in PoA.
func (p *PoA2) Finalize(_ consensus.ChainHeaderReader, _ *types.Header, _ vm.StateDB, _ *types.Body) {
}

// Seal implements consensus.Engine: signs and seals the block.
func (p *PoA2) Seal(chain consensus.ChainHeaderReader, block *types.Block, results chan<- *types.Block, stop <-chan struct{}) error {
	header := block.Header()
	number := header.Number.Uint64()
	if number == 0 {
		return errUnknownBlock
	}

	// Resolve signer address and check for PQC mode.
	p.lock.RLock()
	pqcSecKey := p.pqcSecKey
	pqcPubKey := p.pqcPubKey
	pqcSigner := p.pqcSigner
	ecdsaSigner := p.signer
	signFn := p.signFn
	cal := p.pqcCAL
	p.lock.RUnlock()

	pqcMode := len(pqcSecKey) > 0
	var signer common.Address
	if pqcMode {
		signer = pqcSigner
		if cal == nil {
			cal = pqc.Default
		}
	} else {
		signer = ecdsaSigner
		if signer == (common.Address{}) || signFn == nil {
			return errMissingSignerFn
		}
	}

	snap, err := p.snapshot(chain, number-1, header.ParentHash, nil)
	if err != nil {
		return err
	}

	emergency := snap.isEmergency()

	if !emergency && number > uint64(p.config.InactivityThreshold) {
		if _, isStandby := snap.Standbys[signer]; isStandby {
			threshold := p.config.InactivityThreshold
			if threshold == 0 {
				threshold = 10
			}
			stallSec := threshold * p.config.Period
			parentHeader := chain.GetHeaderByHash(header.ParentHash)
			if parentHeader != nil {
				chainAge := uint64(time.Now().Unix()) - parentHeader.Time
				if chainAge >= stallSec {
					emergency = true
				}
			}
		}
	}

	// Verify the signer is eligible to seal this block.
	if _, active := snap.Signers[signer]; !active {
		if !emergency {
			return errNotActiveValidator
		}
		if _, standby := snap.Standbys[signer]; !standby {
			return errNotActiveValidator
		}
	}

	// Spam protection.
	if !emergency {
		p.lock.RLock()
		solo := p.soloMode
		p.lock.RUnlock()

		if !solo {
			hasOtherRecent := false
			for _, addr := range snap.Recents {
				if addr != signer {
					hasOtherRecent = true
					break
				}
			}
			if hasOtherRecent {
				for seen, recent := range snap.Recents {
					if recent == signer {
						if limit := uint64(len(snap.Signers)/2 + 1); seen > number-limit {
							log.Info("PoA2: signed recently, waiting for next turn")
							return errRecentlySigned
						}
					}
				}
			}
		}
	}

	// ── Sign the block ────────────────────────────────────────────────────────
	if pqcMode {
		// ML-DSA path: sign with TierConsensus key and embed pubkey+sig.
		sealHash := PQCSealHash(header)
		sig, err := cal.DSASign(pqc.TierConsensus, pqcSecKey, sealHash.Bytes())
		if err != nil {
			return fmt.Errorf("poa2: pqc seal: %w", err)
		}
		sealed, err := SealIntoPQCExtra(header.Extra, pqcPubKey, sig)
		if err != nil {
			return fmt.Errorf("poa2: embed pqc seal: %w", err)
		}
		header.Extra = sealed
	} else {
		// ECDSA path (legacy).
		sealHash := SealHash(header).Bytes()
		sig, err := signFn(accounts.Account{Address: signer}, accounts.MimetypeClique, sealHash)
		if err != nil {
			return err
		}
		header.Extra = SealIntoExtra(header.Extra, sig)
	}

	// Send the sealed block
	select {
	case results <- block.WithSeal(header):
	default:
		log.Warn("PoA2: seal result channel full, dropped block")
	}
	return nil
}

// SealHash implements consensus.Engine.
func (p *PoA2) SealHash(header *types.Header) common.Hash {
	return SealHash(header)
}

// SealHash returns the hash of a block prior to sealing (i.e. without the 65-byte signature).
func SealHash(header *types.Header) (hash common.Hash) {
	hasher := keccak.NewLegacyKeccak256()
	encodeSigHeader(hasher, header)
	hasher.(crypto.KeccakState).Read(hash[:])
	return hash
}

// encodeSigHeader RLP-encodes the header stripping the trailing seal bytes from Extra.
func encodeSigHeader(w io.Writer, header *types.Header) {
	enc := []interface{}{
		header.ParentHash,
		header.UncleHash,
		header.Coinbase,
		header.Root,
		header.TxHash,
		header.ReceiptHash,
		header.Bloom,
		header.Difficulty,
		header.Number,
		header.GasLimit,
		header.GasUsed,
		header.Time,
		header.Extra[:len(header.Extra)-crypto.SignatureLength],
		header.MixDigest,
		header.Nonce,
	}
	if header.BaseFee != nil {
		enc = append(enc, header.BaseFee)
	}
	if err := rlp.Encode(w, enc); err != nil {
		panic("poa2: can't encode: " + err.Error())
	}
}

// CalcDifficulty implements consensus.Engine.
func (p *PoA2) CalcDifficulty(chain consensus.ChainHeaderReader, time uint64, parent *types.Header) *big.Int {
	snap, err := p.snapshot(chain, parent.Number.Uint64(), parent.Hash(), nil)
	if err != nil {
		return nil
	}
	if snap.isEmergency() {
		return new(big.Int).Set(emergencyDifficulty)
	}
	p.lock.RLock()
	signer := p.signer
	p.lock.RUnlock()
	return calcDifficulty(snap, signer)
}

func calcDifficulty(snap *Snapshot, signer common.Address) *big.Int {
	if snap.inturn(snap.Number+1, signer) {
		return new(big.Int).Set(diffInTurn)
	}
	return new(big.Int).Set(diffNoTurn)
}

// Close implements consensus.Engine.
func (p *PoA2) Close() error {
	select {
	case <-p.closeCh:
		// already closed
	default:
		close(p.closeCh)
	}
	p.wg.Wait()
	if p.sam != nil {
		p.sam.stop()
	}
	return nil
}

// StartSAM wires the SAM+ controller to the given TxPool and begins listening
// for new-transaction events. Call this once after the TxPool is initialised.
func (p *PoA2) StartSAM(txpool interface {
	SubscribeTransactions(ch chan<- core.NewTxsEvent, reorgs bool) event.Subscription
}) {
	if p.sam != nil {
		p.sam.start(txpool)
	}
}

// APIs returns the RPC API endpoints provided by the PoA2 engine.
func (p *PoA2) APIs(chain consensus.ChainHeaderReader) []rpc.API {
	return []rpc.API{{
		Namespace: "poa2",
		Service:   &API{chain: chain, engine: p},
	}}
}

// Propose adds or removes an address from the pending Clique-style proposal list.
func (p *PoA2) Propose(address common.Address, auth bool) {
	p.lock.Lock()
	defer p.lock.Unlock()
	p.proposals[address] = auth
}

// Discard removes an address from the pending proposal list.
func (p *PoA2) Discard(address common.Address) {
	p.lock.Lock()
	defer p.lock.Unlock()
	delete(p.proposals, address)
}

// snapshot retrieves the authorization snapshot at a given point in time,
// loading or rebuilding it from the database and cached headers as needed.
func (p *PoA2) snapshot(chain consensus.ChainHeaderReader, number uint64, hash common.Hash, parents []*types.Header) (*Snapshot, error) {
	var (
		headers []*types.Header
		snap    *Snapshot
	)
	for snap == nil {
		if s, ok := p.recents.Get(hash); ok {
			snap = s
			break
		}
		if number%checkpointInterval == 0 {
			if s, err := loadSnapshot(p.config, p.signatures, p.db, hash); err == nil {
				log.Trace("PoA2: loaded snapshot from disk", "number", number, "hash", hash)
				snap = s
				break
			}
		}
		if number == 0 || (number%p.config.Epoch == 0 && (len(headers) > params.FullImmutabilityThreshold || chain.GetHeaderByNumber(number-1) == nil)) {
			checkpoint := chain.GetHeaderByNumber(number)
			if checkpoint != nil {
				h := checkpoint.Hash()
				entries, err := DecodeEpochExtra(checkpoint.Extra)
				if err != nil {
					return nil, err
				}
				snap = newSnapshot(p.config, p.signatures, number, h, entries)
				if err := snap.store(p.db); err != nil {
					return nil, err
				}
				log.Info("PoA2: stored checkpoint snapshot", "number", number, "hash", h)
				break
			}
		}
		var header *types.Header
		if len(parents) > 0 {
			header = parents[len(parents)-1]
			if header.Hash() != hash || header.Number.Uint64() != number {
				return nil, consensus.ErrUnknownAncestor
			}
			parents = parents[:len(parents)-1]
		} else {
			header = chain.GetHeader(hash, number)
			if header == nil {
				return nil, consensus.ErrUnknownAncestor
			}
		}
		headers = append(headers, header)
		number, hash = number-1, header.ParentHash
	}

	// Reverse headers (oldest first) then apply to snapshot
	for i, j := 0, len(headers)-1; i < j; i, j = i+1, j-1 {
		headers[i], headers[j] = headers[j], headers[i]
	}
	snap, err := snap.apply(headers)
	if err != nil {
		return nil, err
	}
	p.recents.Add(snap.Hash, snap)

	if snap.Number%checkpointInterval == 0 && len(headers) > 0 {
		if err := snap.store(p.db); err != nil {
			return nil, err
		}
		log.Trace("PoA2: saved snapshot to disk", "number", snap.Number, "hash", snap.Hash)
	}
	return snap, nil
}

// ecrecover extracts the validator address from a signed block header.
func ecrecover(header *types.Header, sigcache *sigLRU) (common.Address, error) {
	hash := header.Hash()
	if addr, ok := sigcache.Get(hash); ok {
		return addr, nil
	}
	if len(header.Extra) < extraSeal {
		return common.Address{}, errMissingSignature
	}
	sig := header.Extra[len(header.Extra)-extraSeal:]

	pubkey, err := crypto.Ecrecover(SealHash(header).Bytes(), sig)
	if err != nil {
		return common.Address{}, err
	}
	var signer common.Address
	copy(signer[:], crypto.Keccak256(pubkey[1:])[12:])
	sigcache.Add(hash, signer)
	return signer, nil
}
