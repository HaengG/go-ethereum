package common

// Poly is a polynomial over Z_q[x]/(x^256 + 1).
// Coefficients are not always reduced; call Normalize() when needed.
type Poly [N]uint32

func (p *Poly) ReduceLe2Q() {
	for i := uint(0); i < N; i++ {
		p[i] = ReduceLe2Q(p[i])
	}
}

func (p *Poly) Normalize() {
	for i := uint(0); i < N; i++ {
		p[i] = modQ(p[i])
	}
}

func (p *Poly) NormalizeAssumingLe2Q() {
	for i := 0; i < N; i++ {
		p[i] = le2qModQ(p[i])
	}
}

func (p *Poly) Add(a, b *Poly) {
	for i := uint(0); i < N; i++ {
		p[i] = a[i] + b[i]
	}
}

// Sub sets p to a - b. Assumes coefficients of b are < 2q.
func (p *Poly) Sub(a, b *Poly) {
	for i := uint(0); i < N; i++ {
		p[i] = a[i] + (2*Q - b[i])
	}
}

// Exceeds reports whether the supnorm of p is ≥ bound (requires normalized p).
func (p *Poly) Exceeds(bound uint32) bool {
	for i := 0; i < N; i++ {
		x := int32((Q-1)/2) - int32(p[i])
		x ^= (x >> 31)
		x = int32((Q-1)/2) - x
		if uint32(x) >= bound {
			return true
		}
	}
	return false
}

// Power2Round splits p into (p0+Q, p1) per coefficient.
func (p *Poly) Power2Round(p0PlusQ, p1 *Poly) {
	for i := 0; i < N; i++ {
		p0PlusQ[i], p1[i] = power2round(p[i])
	}
}

// MulHat sets p to pointwise product of a and b in Montgomery form (result bounded by 2q).
func (p *Poly) MulHat(a, b *Poly) {
	for i := 0; i < N; i++ {
		p[i] = montReduceLe2Q(uint64(a[i]) * uint64(b[i]))
	}
}

// MulBy2toD sets p to 2^D * q without reducing.
func (p *Poly) MulBy2toD(q *Poly) {
	for i := 0; i < N; i++ {
		p[i] = q[i] << D
	}
}

// NTT executes an in-place forward NTT. Coefficients must be in Montgomery form, bounded by 2Q.
func (p *Poly) NTT() {
	p.nttGeneric()
}

// InvNTT executes an in-place inverse NTT and multiplies by the Montgomery factor R.
func (p *Poly) InvNTT() {
	p.invNttGeneric()
}

// PackLe16 writes p with coefficients in [0,16) to buf (len N/2).
func (p *Poly) PackLe16(buf []byte) {
	j := 0
	for i := 0; i < PolyLe16Size; i++ {
		buf[i] = byte(p[j]) | byte(p[j+1]<<4)
		j += 2
	}
}
