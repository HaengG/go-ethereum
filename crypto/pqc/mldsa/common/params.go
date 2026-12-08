// Package common provides the shared Dilithium/ML-DSA primitive types
// used by the PC-DSA-Consensus and PC-DSA-Standard profile wrappers.
// It mirrors the public interface of circl/sign/internal/dilithium so that
// the algorithm files can be ported with minimal changes.
package common

const (
	SeedSize     = 32
	N            = 256
	Q            = 8380417 // 2²³ - 2¹³ + 1
	QBits        = 23
	Qinv         = 4236238847 // = -(q^-1) mod 2³²
	ROver256     = 41978      // = (256)⁻¹ R² mod q, R=2³²
	D            = 13
	PolyT1Size   = (N * (QBits - D)) / 8
	PolyT0Size   = (N * D) / 8
	PolyLe16Size = N / 2
)
