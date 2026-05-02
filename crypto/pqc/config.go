package pqc

import (
	"errors"
	"math/big"
)

// Config holds the PQC configuration for a chain.
// Stored in genesis ChainConfig and passed into TieredCAL.
type Config struct {
	// Profile assignments — override defaults from params.go.
	ConsensusDSAProfile string `json:"consensusDsaProfile"` // default: ProfileConsensus
	TxDSAProfile        string `json:"txDsaProfile"`        // default: ProfileStandard
	KEMProfile          string `json:"kemProfile"`          // default: ProfileKEMSession

	// Migration fork blocks (nil = not yet activated).
	HybridForkBlock      *big.Int `json:"hybridForkBlock,omitempty"`
	MandatoryHybridBlock *big.Int `json:"mandatoryHybridBlock,omitempty"`
	PQCOnlyForkBlock     *big.Int `json:"pqcOnlyForkBlock,omitempty"`
	HybridSecurityModel  string   `json:"hybridSecurityModel"` // "and" | "or"

	// Epoch key refresh — derives per-epoch TierConsensus keys from a master secret.
	EpochKeyRefresh bool   `json:"epochKeyRefresh"`
	EpochLength     uint64 `json:"epochLength"`

	// Emergency rollback — re-enables ECDSA when a PQC vulnerability is found.
	EmergencyRollbackEnabled bool     `json:"emergencyRollbackEnabled"`
	EmergencyRollbackBlock   *big.Int `json:"emergencyRollbackBlock,omitempty"`
}

// DefaultConfig returns a sensible default (no fork blocks activated).
func DefaultConfig() *Config {
	return &Config{
		ConsensusDSAProfile: ProfileConsensus,
		TxDSAProfile:        ProfileStandard,
		KEMProfile:          ProfileKEMSession,
		HybridSecurityModel: "and",
		EpochKeyRefresh:     true,
		EpochLength:         30000,
	}
}

// Validate checks that all profile names are registered.
func (c *Config) Validate() error {
	if !ValidDSAProfile(c.consensusProfile()) {
		return errors.New("pqc: unknown ConsensusDSAProfile: " + c.consensusProfile())
	}
	if !ValidDSAProfile(c.txProfile()) {
		return errors.New("pqc: unknown TxDSAProfile: " + c.txProfile())
	}
	if !ValidKEMProfile(c.kemProfile()) {
		return errors.New("pqc: unknown KEMProfile: " + c.kemProfile())
	}
	return nil
}

// Phase returns the current migration phase for blockNum:
//
//	0 = ECDSA only
//	1 = Optional hybrid
//	2 = Mandatory hybrid
//	3 = PQC only
func (c *Config) Phase(blockNum *big.Int) int {
	if c == nil || blockNum == nil {
		return 0
	}
	if c.EmergencyRollbackEnabled && c.EmergencyRollbackBlock != nil &&
		blockNum.Cmp(c.EmergencyRollbackBlock) >= 0 {
		return 1 // rollback to optional hybrid
	}
	if c.PQCOnlyForkBlock != nil && blockNum.Cmp(c.PQCOnlyForkBlock) >= 0 {
		return 3
	}
	if c.MandatoryHybridBlock != nil && blockNum.Cmp(c.MandatoryHybridBlock) >= 0 {
		return 2
	}
	if c.HybridForkBlock != nil && blockNum.Cmp(c.HybridForkBlock) >= 0 {
		return 1
	}
	return 0
}

// IsPQCEnabled returns true when PQC transactions are permitted.
func (c *Config) IsPQCEnabled(blockNum *big.Int) bool {
	return c.Phase(blockNum) >= 1
}

// IsPQCOnly returns true when only PQC transactions are accepted.
func (c *Config) IsPQCOnly(blockNum *big.Int) bool {
	return c.Phase(blockNum) == 3
}

// profileFor resolves a SecurityTier to a DSA profile name using this config.
func (c *Config) profileFor(tier SecurityTier) string {
	switch tier {
	case TierConsensus:
		return c.consensusProfile()
	case TierStandard:
		return c.txProfile()
	}
	return ProfileStandard
}

func (c *Config) consensusProfile() string {
	if c != nil && c.ConsensusDSAProfile != "" {
		return c.ConsensusDSAProfile
	}
	return ProfileConsensus
}

func (c *Config) txProfile() string {
	if c != nil && c.TxDSAProfile != "" {
		return c.TxDSAProfile
	}
	return ProfileStandard
}

func (c *Config) kemProfile() string {
	if c != nil && c.KEMProfile != "" {
		return c.KEMProfile
	}
	return ProfileKEMSession
}
