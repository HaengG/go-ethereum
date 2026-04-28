package poa2

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
)

// API exposes PoA2 engine functions over the RPC interface.
type API struct {
	chain  consensus.ChainHeaderReader
	engine *PoA2
}

// GetSnapshot retrieves the state snapshot at a given block.
func (api *API) GetSnapshot(number *rpc.BlockNumber) (*Snapshot, error) {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	if header == nil {
		return nil, errUnknownBlock
	}
	return api.engine.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
}

// GetSnapshotAtHash retrieves the state snapshot at the block with the given hash.
func (api *API) GetSnapshotAtHash(hash common.Hash) (*Snapshot, error) {
	header := api.chain.GetHeaderByHash(hash)
	if header == nil {
		return nil, errUnknownBlock
	}
	return api.engine.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
}

// ValidatorInfo holds the role and activity status of a single validator.
type ValidatorInfo struct {
	Address       common.Address `json:"address"`
	Role          string         `json:"role"`
	InactiveCount uint64         `json:"inactiveCount"`
	LastActive    uint64         `json:"lastActive"`
}

// GetValidators returns information about all validators at the latest block.
func (api *API) GetValidators(number *rpc.BlockNumber) ([]ValidatorInfo, error) {
	snap, err := api.GetSnapshot(number)
	if err != nil {
		return nil, err
	}
	infos := make([]ValidatorInfo, 0, len(snap.Roles))
	for addr, role := range snap.Roles {
		var roleStr string
		switch role {
		case RoleActive:
			roleStr = "active"
		case RoleStandby:
			roleStr = "standby"
		case RoleRedundant:
			roleStr = "redundant"
		default:
			roleStr = "unknown"
		}
		infos = append(infos, ValidatorInfo{
			Address:       addr,
			Role:          roleStr,
			InactiveCount: snap.InactiveCount[addr],
			LastActive:    snap.LastActive[addr],
		})
	}
	return infos, nil
}

// Propose votes to add or remove a signer from the active validator set
// (Clique-compatible governance vote).
func (api *API) Propose(address common.Address, auth bool) {
	api.engine.Propose(address, auth)
}

// Discard cancels a pending proposal for the given address.
func (api *API) Discard(address common.Address) {
	api.engine.Discard(address)
}

// Proposals returns the list of current pending governance proposals.
func (api *API) Proposals() map[common.Address]bool {
	api.engine.lock.RLock()
	defer api.engine.lock.RUnlock()
	proposals := make(map[common.Address]bool, len(api.engine.proposals))
	for addr, auth := range api.engine.proposals {
		proposals[addr] = auth
	}
	return proposals
}

// IsEmergency reports whether the chain is currently in emergency mode.
func (api *API) IsEmergency(number *rpc.BlockNumber) (bool, error) {
	snap, err := api.GetSnapshot(number)
	if err != nil {
		return false, err
	}
	return snap.isEmergency(), nil
}

// PendingTransitions returns the current standby→active transition votes.
func (api *API) PendingTransitions(number *rpc.BlockNumber) ([]*TransitionVote, error) {
	snap, err := api.GetSnapshot(number)
	if err != nil {
		return nil, err
	}
	return snap.TransitionVotes, nil
}

// SAMStatusResult is the response type for GetSAMStatus.
type SAMStatusResult struct {
	Enabled  bool   `json:"enabled"`
	State    string `json:"state"`
	Cooldown uint64 `json:"cooldownSeconds"`
}

// GetSAMStatus returns the current Smart Auto-Mining state of this node.
// State is one of "Idle", "Active", or "Cooldown".
// If SAM+ is disabled the state field is "Disabled".
func (api *API) GetSAMStatus() *SAMStatusResult {
	sam := api.engine.sam
	if sam == nil {
		return &SAMStatusResult{Enabled: false, State: "Disabled"}
	}
	var stateStr string
	switch sam.State() {
	case SAMIdle:
		stateStr = "Idle"
	case SAMActive:
		stateStr = "Active"
	case SAMCooldown:
		stateStr = "Cooldown"
	default:
		stateStr = "Unknown"
	}
	return &SAMStatusResult{
		Enabled:  true,
		State:    stateStr,
		Cooldown: uint64(sam.cooldown.Seconds()),
	}
}
