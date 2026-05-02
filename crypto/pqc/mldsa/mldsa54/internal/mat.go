package internal

import (
	common "github.com/ethereum/go-ethereum/crypto/pqc/mldsa/common"
)

// Mat is a K×L matrix of polynomials.
type Mat [K]VecL

// Derive expands the given seed into the matrix A (= ExpandA in the spec).
func (m *Mat) Derive(seed *[32]byte) {
	for i := uint16(0); i < K; i++ {
		for j := uint16(0); j < L; j++ {
			PolyDeriveUniform(&m[i][j], seed, (i<<8)+j)
		}
	}
}

// PolyDotHat computes the inner product of a and b (pointwise multiplication in NTT domain).
// Assumes both vectors are in Montgomery form. Result coefficients are bounded by 2Lq.
func PolyDotHat(p *common.Poly, a, b *VecL) {
	var t common.Poly
	*p = common.Poly{}
	for i := 0; i < L; i++ {
		t.MulHat(&a[i], &b[i])
		p.Add(&t, p)
	}
}
