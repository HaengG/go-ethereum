// PC-DSA-Consensus custom ML-DSA parameter set: K=3, L=3.
// Lighter than ML-DSA-44 (K=4,L=4); designed for validator identity
// authentication on PureChain where keys are session-scoped.

package internal

const (
	Name          = "PC-DSA-Consensus"
	K             = 3
	L             = 3
	Eta           = 2
	DoubleEtaBits = 3
	Omega         = 60
	Tau           = 39
	Gamma1Bits    = 17
	Gamma2        = 95232
	NIST          = true
	TRSize        = 64
	CTildeSize    = 32
)
