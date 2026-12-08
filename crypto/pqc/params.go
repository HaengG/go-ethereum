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
	// ProfileConsensus maps to ML-DSA-44 (k=4, l=4; NIST FIPS 204 Category 2).
	ProfileConsensus = "PC-DSA-Consensus"

	// ProfileStandard maps to ML-DSA-65 (k=6, l=5; NIST FIPS 204 Category 3).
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
	// proxyImpl names the backing ML-DSA package ("mldsa44" or "mldsa65").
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
// Sizes match the NIST FIPS 204 ML-DSA parameter sets backing each profile.
var DSAProfiles = map[string]DSAProfile{
	ProfileConsensus: {
		Name: ProfileConsensus,
		// ML-DSA-44 (k=4, l=4): NIST FIPS 204 Category 2.
		PublicKeySize: 1312, SecretKeySize: 2560, SignatureSize: 2420,
		SecurityBits: 128, QuantumBits: 85,
		proxyImpl: "mldsa44",
	},
	ProfileStandard: {
		Name: ProfileStandard,
		// ML-DSA-65 (k=6, l=5): NIST FIPS 204 Category 3.
		PublicKeySize: 1952, SecretKeySize: 4032, SignatureSize: 3309,
		SecurityBits: 192, QuantumBits: 128,
		proxyImpl: "mldsa65",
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
