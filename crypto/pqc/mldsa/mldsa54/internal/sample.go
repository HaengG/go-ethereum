package internal

import (
	"encoding/binary"

	common "github.com/ethereum/go-ethereum/crypto/pqc/mldsa/common"
	"golang.org/x/crypto/sha3"
)

// DeriveX4Available is false; the SIMD fourway path is not used.
var DeriveX4Available = false

// PolyDeriveUniform samples p uniformly from the given seed and nonce.
// p will be normalized.
func PolyDeriveUniform(p *common.Poly, seed *[32]byte, nonce uint16) {
	var i int
	var buf [12 * 16]byte // 168 bytes = SHAKE-128 rate

	sample := func() {
		for j := 0; j < 168 && i < common.N; j += 3 {
			t := (uint32(buf[j]) | (uint32(buf[j+1]) << 8) |
				(uint32(buf[j+2]) << 16)) & 0x7fffff
			if t < common.Q {
				p[i] = t
				i++
			}
		}
	}

	var iv [34]byte // 32-byte seed + 2-byte nonce
	h := sha3.NewShake128()
	copy(iv[:32], seed[:])
	iv[32] = uint8(nonce)
	iv[33] = uint8(nonce >> 8)
	_, _ = h.Write(iv[:])

	for i < common.N {
		_, _ = h.Read(buf[:168])
		sample()
	}
}

// PolyDeriveUniformLeqEta samples p with coefficients in [q-η, q+η].
func PolyDeriveUniformLeqEta(p *common.Poly, seed *[64]byte, nonce uint16) {
	var i int
	var buf [9 * 16]byte // 136 = SHAKE-256 rate

	sample := func() {
		for j := 0; j < 136 && i < common.N; j++ {
			t1 := uint32(buf[j]) & 15
			t2 := uint32(buf[j]) >> 4
			if Eta == 2 {
				if t1 <= 14 {
					t1 -= ((205 * t1) >> 10) * 5
					p[i] = common.Q + Eta - t1
					i++
				}
				if t2 <= 14 && i < common.N {
					t2 -= ((205 * t2) >> 10) * 5
					p[i] = common.Q + Eta - t2
					i++
				}
			} else if Eta == 4 {
				if t1 <= 2*Eta {
					p[i] = common.Q + Eta - t1
					i++
				}
				if t2 <= 2*Eta && i < common.N {
					p[i] = common.Q + Eta - t2
					i++
				}
			} else {
				panic("unsupported η")
			}
		}
	}

	var iv [66]byte // 64-byte seed + 2-byte nonce
	h := sha3.NewShake256()
	copy(iv[:64], seed[:])
	iv[64] = uint8(nonce)
	iv[65] = uint8(nonce >> 8)
	_, _ = h.Write(iv[:])

	for i < common.N {
		_, _ = h.Read(buf[:136])
		sample()
	}
}

// VecLDeriveUniformLeGamma1 samples v[i] uniformly in (-γ₁, γ₁].
func VecLDeriveUniformLeGamma1(v *VecL, seed *[64]byte, nonce uint16) {
	for i := 0; i < L; i++ {
		PolyDeriveUniformLeGamma1(&v[i], seed, nonce+uint16(i))
	}
}

// PolyDeriveUniformLeGamma1 samples p uniformly in (-γ₁, γ₁].
func PolyDeriveUniformLeGamma1(p *common.Poly, seed *[64]byte, nonce uint16) {
	var buf [PolyLeGamma1Size]byte
	var iv [66]byte
	h := sha3.NewShake256()
	copy(iv[:64], seed[:])
	iv[64] = uint8(nonce)
	iv[65] = uint8(nonce >> 8)
	_, _ = h.Write(iv[:])
	_, _ = h.Read(buf[:])
	PolyUnpackLeGamma1(p, buf[:])
}

// PolyDeriveUniformBall samples p with τ non-zero coefficients in {q-1, 1}.
func PolyDeriveUniformBall(p *common.Poly, seed []byte) {
	var buf [136]byte
	h := sha3.NewShake256()
	_, _ = h.Write(seed[:])
	_, _ = h.Read(buf[:])

	signs := binary.LittleEndian.Uint64(buf[:])
	bufOff := 8

	*p = common.Poly{}
	for i := uint16(common.N - Tau); i < common.N; i++ {
		var b uint16
		for {
			if bufOff >= 136 {
				_, _ = h.Read(buf[:])
				bufOff = 0
			}
			b = uint16(buf[bufOff])
			bufOff++
			if b <= i {
				break
			}
		}
		p[i] = p[b]
		p[b] = 1
		p[b] ^= uint32((-(signs & 1)) & (1 | (common.Q - 1)))
		signs >>= 1
	}
}
