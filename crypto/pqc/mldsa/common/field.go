package common

// ReduceLe2Q returns a y < 2q with y ≡ x (mod q).
func ReduceLe2Q(x uint32) uint32 {
	x1 := x >> 23
	x2 := x & 0x7FFFFF
	return x2 + (x1 << 13) - x1
}

// modQ returns x mod q.
func modQ(x uint32) uint32 {
	return le2qModQ(ReduceLe2Q(x))
}

// montReduceLe2Q computes Montgomery reduction: given x·R ≤ q·2³², return y ≤ 2q with y ≡ x (mod q).
func montReduceLe2Q(x uint64) uint32 {
	m := (x * Qinv) & 0xffffffff
	return uint32((x + m*uint64(Q)) >> 32)
}

// le2qModQ returns x mod q for 0 ≤ x < 2q.
func le2qModQ(x uint32) uint32 {
	x -= Q
	mask := uint32(int32(x) >> 31)
	return x + (mask & Q)
}

// power2round splits 0 ≤ a < Q into (a0+Q, a1) with a = a1·2ᴰ + a0 and -2ᴰ⁻¹ < a0 ≤ 2ᴰ⁻¹.
func power2round(a uint32) (a0plusQ, a1 uint32) {
	a0 := a & ((1 << D) - 1)
	a0 -= (1 << (D - 1)) + 1
	a0 += uint32(int32(a0)>>31) & (1 << D)
	a0 -= (1 << (D - 1)) - 1
	a0plusQ = Q + a0
	a1 = (a - a0) >> D
	return
}
