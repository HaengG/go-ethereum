// PC-DSA-Standard custom ML-DSA parameter set: K=5, L=4.
// Between ML-DSA-65 (K=6,L=5) and ML-DSA-44 in security/size trade-off;
// used for on-chain transaction signing in PureChain.

package internal

const (
	Name          = "PC-DSA-Standard"
	K             = 5
	L             = 4
	Eta           = 4
	DoubleEtaBits = 4
	Omega         = 60
	Tau           = 49
	Gamma1Bits    = 19
	Gamma2        = 261888
	NIST          = true
	TRSize        = 64
	CTildeSize    = 48
)
