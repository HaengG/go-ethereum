package core

import (
	"encoding/binary"
	"errors"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/params"
)

// PQCRegistryAddress holds the write-once migration bindings in consensus state.
var PQCRegistryAddress = common.HexToAddress("0x0000000000000000000000000000000000005051")

var (
	ErrPQCKeyBindingMismatch = errors.New("PQC key binding mismatch")
	ErrPQCKeyNotRegistered   = errors.New("PQC key not registered")
)

func slotAddrToPKHash(addr common.Address) common.Hash {
	return crypto.Keccak256Hash([]byte("pqc.registry.addr"), addr.Bytes())
}

func slotPKHashToAddr(pkHash common.Hash) common.Hash {
	return crypto.Keccak256Hash([]byte("pqc.registry.hash"), pkHash.Bytes())
}

func slotPQCPublicKey(pkHash common.Hash, offset int) common.Hash {
	var index [8]byte
	binary.BigEndian.PutUint64(index[:], uint64(offset))
	return crypto.Keccak256Hash([]byte("pqc.registry.pub"), pkHash.Bytes(), index[:])
}

// GetRegisteredPQCPubKeyHash returns zero for an unregistered account.
func GetRegisteredPQCPubKeyHash(db vm.StateDB, addr common.Address) common.Hash {
	return db.GetState(PQCRegistryAddress, slotAddrToPKHash(addr))
}

// GetAddressByPQCPubKeyHash resolves a registered key, including the zero address.
func GetAddressByPQCPubKeyHash(db vm.StateDB, pkHash common.Hash) (common.Address, bool) {
	value := db.GetState(PQCRegistryAddress, slotPKHashToAddr(pkHash))
	return common.BytesToAddress(value[12:]), value != (common.Hash{})
}

// registeredPQCPublicKey reads the full key needed to verify hash-mode signatures.
// Key bytes, like bindings, live in the trie rather than a process-local cache.
func registeredPQCPublicKey(db vm.StateDB, pkHash common.Hash) []byte {
	size := pqc.Default.ProfileFor(pqc.TierStandard).PublicKeySize
	pub := make([]byte, size)
	for offset := 0; offset < size; offset += common.HashLength {
		word := db.GetState(PQCRegistryAddress, slotPQCPublicKey(pkHash, offset))
		copy(pub[offset:], word[:])
	}
	return pub
}

// ValidatePQCBinding checks admission without modifying state. Txpool callers
// must use this form: only block execution may register a new binding.
func ValidatePQCBinding(db vm.StateDB, phase int, tx *types.Transaction, sender common.Address) error {
	return validatePQCBinding(db, phase, tx, sender, false)
}

// ValidateAndUpdatePQCBinding checks admission and records permitted first bindings.
// StateDB journaling and trie commits give these writes normal reorg semantics.
func ValidateAndUpdatePQCBinding(db vm.StateDB, phase int, tx *types.Transaction, sender common.Address) error {
	return validatePQCBinding(db, phase, tx, sender, true)
}

func validatePQCBinding(db vm.StateDB, phase int, tx *types.Transaction, sender common.Address, update bool) error {
	if !params.IsTxTypeAllowed(phase, tx.Type()) {
		return ErrTxTypeNotSupported
	}
	if tx.Type() != types.HybridTxType && tx.Type() != types.PQCTxType {
		return nil
	}
	pub := tx.PQCPublicKey()
	if mode, ok := tx.PQCPubKeyMode(); ok && mode == types.PubKeyModeHash {
		if len(pub) != common.HashLength {
			return types.ErrInvalidPQCPublicKey
		}
		pkHash := common.BytesToHash(pub)
		addr, found := GetAddressByPQCPubKeyHash(db, pkHash)
		if !found {
			return ErrPQCKeyNotRegistered
		}
		if addr != sender || GetRegisteredPQCPubKeyHash(db, sender) != pkHash {
			return ErrPQCKeyBindingMismatch
		}
		_, err := types.MakePQCSigner(tx.ChainId()).SenderWithPublicKey(tx, registeredPQCPublicKey(db, pkHash))
		return err
	}
	if len(pub) != pqc.Default.ProfileFor(pqc.TierStandard).PublicKeySize {
		return types.ErrInvalidPQCPublicKey
	}
	if mode, ok := tx.PQCPubKeyMode(); ok {
		if mode != types.PubKeyModeFull || pqc.PubkeyToAddress(pub) != sender {
			return ErrPQCKeyBindingMismatch
		}
	}
	pkHash := crypto.Keccak256Hash(pub)
	registered := GetRegisteredPQCPubKeyHash(db, sender)
	if registered != (common.Hash{}) && registered != pkHash {
		return ErrPQCKeyBindingMismatch
	}
	if tx.Type() == types.HybridTxType && phase >= params.PQCPhase2 && registered == (common.Hash{}) {
		return ErrPQCKeyNotRegistered
	}
	if addr, found := GetAddressByPQCPubKeyHash(db, pkHash); found && addr != sender {
		return ErrPQCKeyBindingMismatch
	}
	if update && registered == (common.Hash{}) {
		// Keep this storage-only system account alive under EIP-161 pruning.
		if db.GetNonce(PQCRegistryAddress) == 0 {
			db.SetNonce(PQCRegistryAddress, 1, tracing.NonceChangeUnspecified)
		}
		db.SetState(PQCRegistryAddress, slotAddrToPKHash(sender), pkHash)
		value := common.BytesToHash(sender.Bytes())
		value[0] = 1 // presence marker, so the zero address is representable
		db.SetState(PQCRegistryAddress, slotPKHashToAddr(pkHash), value)
		for offset := 0; offset < len(pub); offset += common.HashLength {
			var word common.Hash
			copy(word[:], pub[offset:min(offset+common.HashLength, len(pub))])
			db.SetState(PQCRegistryAddress, slotPQCPublicKey(pkHash, offset), word)
		}
	}
	return nil
}

// NewPQCRegistrySigner adds stateful hash-mode resolution to an ordinary signer.
// The state supplier must return a stable state while Sender runs. Txpool uses
// an isolated snapshot, refreshed at each head, to keep stateless checks and
// background sender recovery from racing with mutable pool state.
func NewPQCRegistrySigner(signer types.Signer, db func() vm.StateDB) types.Signer {
	return &pqcRegistrySigner{Signer: signer, state: db}
}

type pqcRegistrySigner struct {
	types.Signer
	state func() vm.StateDB
	mu    sync.Mutex // StateDB reads can populate internal caches
}

// Equal deliberately disables sender caching: registry resolution must follow
// the current state even if this transaction was seen before a reorg.
func (s *pqcRegistrySigner) Equal(types.Signer) bool { return false }

func (s *pqcRegistrySigner) Sender(tx *types.Transaction) (common.Address, error) {
	mode, ok := tx.PQCPubKeyMode()
	if !ok || mode != types.PubKeyModeHash {
		return s.Signer.Sender(tx)
	}
	ref := tx.PQCPublicKey()
	if len(ref) != common.HashLength {
		return common.Address{}, types.ErrInvalidPQCPublicKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db := s.state()
	if db == nil {
		return common.Address{}, ErrPQCKeyNotRegistered
	}
	pkHash := common.BytesToHash(ref)
	addr, found := GetAddressByPQCPubKeyHash(db, pkHash)
	if !found {
		return common.Address{}, ErrPQCKeyNotRegistered
	}
	if GetRegisteredPQCPubKeyHash(db, addr) != pkHash {
		return common.Address{}, ErrPQCKeyBindingMismatch
	}
	if _, err := types.MakePQCSigner(s.ChainID()).SenderWithPublicKey(tx, registeredPQCPublicKey(db, pkHash)); err != nil {
		return common.Address{}, err
	}
	return addr, nil
}

func pqcSignerForState(signer types.Signer, db vm.StateDB, cfg *params.ChainConfig) types.Signer {
	if cfg.PQC == nil {
		return signer
	}
	return NewPQCRegistrySigner(signer, func() vm.StateDB { return db })
}
