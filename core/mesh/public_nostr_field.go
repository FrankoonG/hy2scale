package mesh

import (
	"encoding/binary"
	"math/bits"
)

// secp256k1 field elements mod p = 2^256 - 0x1000003d1, four 64-bit limbs
// (little endian), always reduced. No allocation: a scalar multiplication
// costs a few hundred field products and nothing on the heap.
type secpFE [4]uint64

const secpC = 0x1000003d1 // 2^256 mod p

var (
	secpFEP     = secpFE{0xfffffffefffffc2f, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff}
	secpFEPm2   = secpFE{0xfffffffefffffc2d, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff} // p-2
	secpFESqrtE = secpFE{0xffffffffbfffff0c, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff} // (p+1)/4
	secpGX      = secpFEFromBytes([32]byte{0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98})
	secpGY      = secpFEFromBytes([32]byte{0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8})
)

func secpFEFromBytes(value [32]byte) secpFE {
	return secpFE{binary.BigEndian.Uint64(value[24:]), binary.BigEndian.Uint64(value[16:]), binary.BigEndian.Uint64(value[8:]), binary.BigEndian.Uint64(value[:8])}
}

func (a secpFE) bytes() [32]byte {
	var out [32]byte
	binary.BigEndian.PutUint64(out[:8], a[3])
	binary.BigEndian.PutUint64(out[8:], a[2])
	binary.BigEndian.PutUint64(out[16:], a[1])
	binary.BigEndian.PutUint64(out[24:], a[0])
	return out
}

func (a secpFE) zero() bool { return a[0]|a[1]|a[2]|a[3] == 0 }

func (a secpFE) odd() bool { return a[0]&1 == 1 }

// lessP: a < p.
func (a secpFE) lessP() bool {
	_, borrow := bits.Sub64(a[0], secpFEP[0], 0)
	_, borrow = bits.Sub64(a[1], secpFEP[1], borrow)
	_, borrow = bits.Sub64(a[2], secpFEP[2], borrow)
	_, borrow = bits.Sub64(a[3], secpFEP[3], borrow)
	return borrow == 1
}

// reduceOnce subtracts p from a value below 2^256 when it is at least p.
func (a secpFE) reduceOnce() secpFE {
	if a.lessP() {
		return a
	}
	var r secpFE
	var borrow uint64
	r[0], borrow = bits.Sub64(a[0], secpFEP[0], 0)
	r[1], borrow = bits.Sub64(a[1], secpFEP[1], borrow)
	r[2], borrow = bits.Sub64(a[2], secpFEP[2], borrow)
	r[3], _ = bits.Sub64(a[3], secpFEP[3], borrow)
	return r
}

func secpAdd(a, b secpFE) secpFE {
	var r secpFE
	var carry uint64
	r[0], carry = bits.Add64(a[0], b[0], 0)
	r[1], carry = bits.Add64(a[1], b[1], carry)
	r[2], carry = bits.Add64(a[2], b[2], carry)
	r[3], carry = bits.Add64(a[3], b[3], carry)
	if carry == 1 {
		// 2^256 = C (mod p); the sum was below 2p, so this cannot carry again
		r[0], carry = bits.Add64(r[0], secpC, 0)
		r[1], carry = bits.Add64(r[1], 0, carry)
		r[2], carry = bits.Add64(r[2], 0, carry)
		r[3], _ = bits.Add64(r[3], 0, carry)
	}
	return r.reduceOnce()
}

func secpSub(a, b secpFE) secpFE {
	var r secpFE
	var borrow uint64
	r[0], borrow = bits.Sub64(a[0], b[0], 0)
	r[1], borrow = bits.Sub64(a[1], b[1], borrow)
	r[2], borrow = bits.Sub64(a[2], b[2], borrow)
	r[3], borrow = bits.Sub64(a[3], b[3], borrow)
	if borrow == 1 {
		// add p: the same as subtracting C modulo 2^256
		r[0], borrow = bits.Sub64(r[0], secpC, 0)
		r[1], borrow = bits.Sub64(r[1], 0, borrow)
		r[2], borrow = bits.Sub64(r[2], 0, borrow)
		r[3], _ = bits.Sub64(r[3], 0, borrow)
	}
	return r
}

func secpMulFE(a, b secpFE) secpFE {
	var t [8]uint64
	for i := range 4 {
		var carry uint64
		for j := range 4 {
			hi, lo := bits.Mul64(a[i], b[j])
			var c uint64
			lo, c = bits.Add64(lo, t[i+j], 0)
			hi += c
			lo, c = bits.Add64(lo, carry, 0)
			hi += c
			t[i+j] = lo
			carry = hi
		}
		t[i+4] = carry
	}
	// t = L + H·2^256 = L + H·C (mod p)
	var r [5]uint64
	var carry uint64
	for i := range 4 {
		hi, lo := bits.Mul64(t[4+i], secpC)
		var c uint64
		lo, c = bits.Add64(lo, t[i], 0)
		hi += c
		lo, c = bits.Add64(lo, carry, 0)
		hi += c
		r[i] = lo
		carry = hi
	}
	r[4] = carry
	hi, lo := bits.Mul64(r[4], secpC)
	var out secpFE
	var c uint64
	out[0], c = bits.Add64(r[0], lo, 0)
	out[1], c = bits.Add64(r[1], hi, c)
	out[2], c = bits.Add64(r[2], 0, c)
	out[3], c = bits.Add64(r[3], 0, c)
	if c == 1 {
		out[0], c = bits.Add64(out[0], secpC, 0)
		out[1], c = bits.Add64(out[1], 0, c)
		out[2], c = bits.Add64(out[2], 0, c)
		out[3], _ = bits.Add64(out[3], 0, c)
	}
	return out.reduceOnce()
}

// secpPow: a^e (square and multiply, e's bits from the top).
func secpPow(a, e secpFE) secpFE {
	result := secpFE{1}
	for limb := 3; limb >= 0; limb-- {
		for bit := 63; bit >= 0; bit-- {
			result = secpMulFE(result, result)
			if e[limb]>>uint(bit)&1 == 1 {
				result = secpMulFE(result, a)
			}
		}
	}
	return result
}

func secpInverse(a secpFE) secpFE { return secpPow(a, secpFEPm2) }

// secpPoint: Jacobian (X/Z², Y/Z³); Z = 0 is the point at infinity.
type secpPoint struct{ x, y, z secpFE }

func (point secpPoint) infinity() bool { return point.z.zero() }

func (point secpPoint) double() secpPoint {
	if point.infinity() || point.y.zero() {
		return secpPoint{}
	}
	yy := secpMulFE(point.y, point.y)
	xyy := secpMulFE(point.x, yy)
	s := secpAdd(xyy, xyy)
	s = secpAdd(s, s)
	xx := secpMulFE(point.x, point.x)
	m := secpAdd(secpAdd(xx, xx), xx)
	x := secpSub(secpMulFE(m, m), secpAdd(s, s))
	yyyy := secpMulFE(yy, yy)
	eight := secpAdd(yyyy, yyyy)
	eight = secpAdd(eight, eight)
	eight = secpAdd(eight, eight)
	y := secpSub(secpMulFE(m, secpSub(s, x)), eight)
	yz := secpMulFE(point.y, point.z)
	return secpPoint{x, y, secpAdd(yz, yz)}
}

// addAffine adds the affine point (x2, y2).
func (point secpPoint) addAffine(x2, y2 secpFE) secpPoint {
	if point.infinity() {
		return secpPoint{x2, y2, secpFE{1}}
	}
	zz := secpMulFE(point.z, point.z)
	u2 := secpMulFE(x2, zz)
	s2 := secpMulFE(y2, secpMulFE(point.z, zz))
	h := secpSub(u2, point.x)
	r := secpSub(s2, point.y)
	if h.zero() {
		if r.zero() {
			return point.double()
		}
		return secpPoint{}
	}
	hh := secpMulFE(h, h)
	hhh := secpMulFE(h, hh)
	v := secpMulFE(point.x, hh)
	x := secpSub(secpSub(secpMulFE(r, r), hhh), secpAdd(v, v))
	y := secpSub(secpMulFE(r, secpSub(v, x)), secpMulFE(point.y, hhh))
	return secpPoint{x, y, secpMulFE(point.z, h)}
}

func (point secpPoint) affine() (secpFE, secpFE, bool) {
	if point.infinity() {
		return secpFE{}, secpFE{}, false
	}
	inverse := secpInverse(point.z)
	inverse2 := secpMulFE(inverse, inverse)
	return secpMulFE(point.x, inverse2), secpMulFE(point.y, secpMulFE(inverse2, inverse)), true
}

// secpScalarMult: k·(x, y), k big endian.
func secpScalarMult(k [32]byte, x, y secpFE) (secpFE, secpFE, bool) {
	var accumulator secpPoint
	for _, value := range k {
		for bit := 7; bit >= 0; bit-- {
			accumulator = accumulator.double()
			if value>>uint(bit)&1 == 1 {
				accumulator = accumulator.addAffine(x, y)
			}
		}
	}
	return accumulator.affine()
}

// secpLiftX: the point with x-coordinate x and an even y (BIP-340).
func secpLiftX(raw [32]byte) (secpFE, secpFE, bool) {
	x := secpFEFromBytes(raw)
	if !x.lessP() || x.zero() {
		return secpFE{}, secpFE{}, false
	}
	c := secpAdd(secpMulFE(secpMulFE(x, x), x), secpFE{7})
	y := secpPow(c, secpFESqrtE)
	if secpMulFE(y, y) != c {
		return secpFE{}, secpFE{}, false
	}
	if y.odd() {
		y = secpSub(secpFE{}, y)
	}
	return x, y, true
}
