package pqc

// SecurityTier defines which cryptographic profile to use.
// Upper layers reference only tiers, never raw algorithm parameters.
type SecurityTier int

const (
	// TierConsensus is used for block sealing, P2P handshake, and ENR signing.
	// Private network, fixed validators, session-scoped — lighter parameters suffice.
	TierConsensus SecurityTier = iota

	// TierStandard is used for transaction signing and transition votes.
	// Data is permanently on-chain; higher security margin required.
	TierStandard
)

// DSA profile name constants.
const (
	// ProfileConsensus uses k=3, l=3 (992B pubkey, 1823B sig).
	ProfileConsensus = "PC-DSA-Consensus"

	// ProfileStandard uses k=5, l=4 (1632B pubkey, 2673B sig).
	ProfileStandard = "PC-DSA-Standard"
)

// KEM profile name constant.
const (
	// ProfileKEMSession targets ~800B ek, ~768B ct.
	// Proxy until circl fork: mlkem512 (800B ek, 768B ct) — sizes already match.
	ProfileKEMSession = "PC-KEM-Session"
)

// DSAProfile holds size constants and metadata for one DSA profile.
type DSAProfile struct {
	Name          string
	PublicKeySize int
	SecretKeySize int
	SignatureSize  int
	SecurityBits  int // classical security estimate (bits)
	QuantumBits   int // quantum security estimate (bits)
	// proxyImpl names the backing ML-DSA package ("mldsa33" or "mldsa54").
	proxyImpl string
}

// KEMProfile holds size constants and metadata for one KEM profile.
type KEMProfile struct {
	Name             string
	EncapsKeySize    int
	DecapsKeySize    int
	CiphertextSize   int
	SharedSecretSize int
	SecurityBits     int
	QuantumBits      int
	proxyImpl        string
}

// DSAProfiles is the registry of all known DSA profiles.
// Sizes are the actual values of the custom PC-DSA parameter sets (Phase 1-B).
var DSAProfiles = map[string]DSAProfile{
	ProfileConsensus: {
		Name: ProfileConsensus,
		// PC-DSA-Consensus (k=3,l=3): smaller than ML-DSA-44 (k=4,l=4)
		PublicKeySize: 992, SecretKeySize: 1952, SignatureSize: 1823,
		SecurityBits: 128, QuantumBits: 85,
		proxyImpl: "mldsa33",
	},
	ProfileStandard: {
		Name: ProfileStandard,
		// PC-DSA-Standard (k=5,l=4): between ML-DSA-44 and ML-DSA-65
		PublicKeySize: 1632, SecretKeySize: 3360, SignatureSize: 2673,
		SecurityBits: 192, QuantumBits: 128,
		proxyImpl: "mldsa54",
	},
}

// KEMProfiles is the registry of all known KEM profiles.
var KEMProfiles = map[string]KEMProfile{
	ProfileKEMSession: {
		Name: ProfileKEMSession,
		// Proxy (mlkem512): sizes already match the target.
		// Target: 800B ek / 1632B dk / 768B ct / 32B ss
		EncapsKeySize: 800, DecapsKeySize: 1632, CiphertextSize: 768, SharedSecretSize: 32,
		SecurityBits: 128, QuantumBits: 90,
		proxyImpl: "mlkem512",
	},
}

// defaultTierProfiles maps SecurityTier → profile name.
// Config can override these per-chain.
var defaultTierProfiles = map[SecurityTier]string{
	TierConsensus: ProfileConsensus,
	TierStandard:  ProfileStandard,
}

// DSAProfileFor returns the DSAProfile for a tier using default mappings.
// Use TieredCAL.ProfileFor when a custom Config is active.
func DSAProfileFor(tier SecurityTier) (DSAProfile, bool) {
	name, ok := defaultTierProfiles[tier]
	if !ok {
		return DSAProfile{}, false
	}
	p, ok := DSAProfiles[name]
	return p, ok
}

// ValidDSAProfile returns true if name is a registered DSA profile.
func ValidDSAProfile(name string) bool {
	_, ok := DSAProfiles[name]
	return ok
}

// ValidKEMProfile returns true if name is a registered KEM profile.
func ValidKEMProfile(name string) bool {
	_, ok := KEMProfiles[name]
	return ok
}
