// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// ECDSA signatures on the P-521 curve (secp521r1), which some TPM makers
// sign their authorities' certificates with and core:crypto/ecdsa does not
// have. Only checking a signature is needed, and everything that goes into
// that is public, so this is written to be plainly correct rather than
// fast or constant-time.
//
// Numbers are nine 64-bit words, least significant first, and are kept in
// Montgomery form modulo the field prime p or the group order n: x is held
// as x·R mod m, with R = 2^576. Points are projective (X:Y:Z) and are added
// with the complete formulas of Renes, Costello and Batina, "Complete
// addition formulas for prime order elliptic curves" (2015), algorithms 4
// and 6 for a = -3. Complete means they need no special case for the point
// at infinity, (0:1:0), or for adding a point to itself.

import "core:crypto/hash"
import "core:encoding/asn1"
import "core:encoding/hex"

@(private = "file")
LIMBS :: 9

@(private = "file")
Nat :: [LIMBS]u64

// A modulus below 2^576 and what Montgomery multiplication needs for it.
@(private = "file")
Modulus :: struct {
	m:   Nat,
	// -m⁻¹ mod 2^64.
	m0i: u64,
	// R mod m, which is 1 in Montgomery form, and R² mod m.
	one: Nat,
	r2:  Nat,
}

@(private = "file")
Point :: struct {
	x, y, z: Nat,
}

// The curve, from SEC 2 version 2, section 2.6.1; big-endian hex.
@(private = "file")
P521_P :: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
@(private = "file")
P521_N :: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
@(private = "file")
P521_B :: "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"
@(private = "file")
P521_GX :: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
@(private = "file")
P521_GY :: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"

// The size of a coordinate or a scalar in bytes.
P521_SIZE :: 66

// The curve's constants, worked out each time; that takes microseconds.
@(private = "file")
Curve :: struct {
	p, n: Modulus,
	// b and the generator, in Montgomery form modulo p.
	b:    Nat,
	g:    Point,
}

@(private = "file")
curve_init :: proc() -> (c: Curve) {
	c.p = modulus_init(nat_from_hex(P521_P))
	c.n = modulus_init(nat_from_hex(P521_N))
	c.b = to_mont(&c.p, nat_from_hex(P521_B))
	c.g = {to_mont(&c.p, nat_from_hex(P521_GX)), to_mont(&c.p, nat_from_hex(P521_GY)), c.p.one}
	return
}

// Checks an ECDSA signature, DER-encoded as in a certificate, over `message`
// hashed with `algorithm`, by the P-521 key `point` (0x04, X, Y).
p521_verify_asn1 :: proc(point: []u8, algorithm: hash.Algorithm, message, signature: []u8) -> bool {
	cursor: asn1.Cursor
	asn1.cursor_init(&cursor, signature)
	sequence, err := asn1.read_sequence(&cursor)
	if err != .None || asn1.done(&cursor) != .None {
		return false
	}
	r, r_err := asn1.read_unsigned_integer_bytes(&sequence)
	s, s_err := asn1.read_unsigned_integer_bytes(&sequence)
	if r_err != .None || s_err != .None || asn1.done(&sequence) != .None {
		return false
	}
	digest: [hash.MAX_DIGEST_SIZE]u8
	return p521_verify_digest(point, hash.hash_bytes_to_buffer(algorithm, message, digest[:]), r, s)
}

// Checks an ECDSA signature (r, s), big-endian unsigned integers, on
// `digest`, as SEC 1 version 2, section 4.1.4, says.
p521_verify_digest :: proc(point: []u8, digest: []u8, r_bytes, s_bytes: []u8) -> bool {
	c := curve_init()
	q, on_curve := point_decode(&c, point)
	if !on_curve {
		return false
	}

	// 1. r and s are integers in [1, n-1].
	r, r_ok := nat_from_bytes(r_bytes)
	s, s_ok := nat_from_bytes(s_bytes)
	if !r_ok || !s_ok || nat_is_zero(r) || nat_is_zero(s) || !nat_less(r, c.n.m) || !nat_less(s, c.n.m) {
		return false
	}

	// 2-3. e is the leftmost 521 bits of the digest. No hash LAC checks with
	// is longer than that, so e is the whole digest; it is below 2^512 < n.
	if len(digest) > 64 {
		return false
	}
	e, _ := nat_from_bytes(digest)

	// 4. u1 = e/s and u2 = r/s, modulo n.
	w := mod_inv(&c.n, to_mont(&c.n, s))
	u1 := from_mont(&c.n, mont_mul(&c.n, to_mont(&c.n, e), w))
	u2 := from_mont(&c.n, mont_mul(&c.n, to_mont(&c.n, r), w))

	// 5. R = u1·G + u2·Q, which must not be the point at infinity.
	point_r := double_scalar_mul(&c, u1, u2, q)
	if nat_is_zero(point_r.z) {
		return false
	}

	// 6-8. The signature is good if R's x, modulo n, is r.
	x := from_mont(&c.p, mont_mul(&c.p, point_r.x, mod_inv(&c.p, point_r.z)))
	if !nat_less(x, c.n.m) {
		x, _ = nat_sub(x, c.n.m)
	}
	return x == r
}

// A point given as 0x04, X, Y, which must be on the curve. The point at
// infinity has no such form, so it is never one.
@(private = "file")
point_decode :: proc(c: ^Curve, data: []u8) -> (p: Point, ok: bool) {
	if len(data) != 1 + 2 * P521_SIZE || data[0] != 0x04 {
		return
	}
	x, x_ok := nat_from_bytes(data[1:][:P521_SIZE])
	y, y_ok := nat_from_bytes(data[1 + P521_SIZE:])
	if !x_ok || !y_ok || !nat_less(x, c.p.m) || !nat_less(y, c.p.m) {
		return
	}
	p = {to_mont(&c.p, x), to_mont(&c.p, y), c.p.one}
	return p, on_curve(c, p)
}

// Whether Y²·Z = X³ - 3·X·Z² + b·Z³, that is, y² = x³ - 3x + b.
@(private = "file")
on_curve :: proc(c: ^Curve, p: Point) -> bool {
	f := &c.p
	zz := mont_mul(f, p.z, p.z)
	left := mont_mul(f, mont_mul(f, p.y, p.y), p.z)
	x3 := mont_mul(f, mont_mul(f, p.x, p.x), p.x)
	ax := mont_mul(f, p.x, zz)
	ax = mod_add(f, mod_add(f, ax, ax), ax)
	bz := mont_mul(f, c.b, mont_mul(f, zz, p.z))
	right := mod_add(f, mod_sub(f, x3, ax), bz)
	return left == right
}

// u1·G + u2·Q, a bit at a time from the top, adding G, Q or G+Q.
@(private = "file")
double_scalar_mul :: proc(c: ^Curve, u1, u2: Nat, q: Point) -> Point {
	both := point_add(c, c.g, q)
	result := Point{{}, c.p.one, {}}
	for bit := LIMBS * 64 - 1; bit >= 0; bit -= 1 {
		result = point_double(c, result)
		a := (u1[bit / 64] >> uint(bit % 64)) & 1
		b := (u2[bit / 64] >> uint(bit % 64)) & 1
		switch {
		case a == 1 && b == 1:
			result = point_add(c, result, both)
		case a == 1:
			result = point_add(c, result, c.g)
		case b == 1:
			result = point_add(c, result, q)
		}
	}
	return result
}

// Algorithm 4 of Renes, Costello and Batina: a + b, for any a and b.
@(private = "file")
point_add :: proc(c: ^Curve, a, b: Point) -> Point {
	f := &c.p
	mul :: mont_mul
	add :: mod_add
	sub :: mod_sub
	x1, y1, z1 := a.x, a.y, a.z
	x2, y2, z2 := b.x, b.y, b.z
	t0 := mul(f, x1, x2)
	t1 := mul(f, y1, y2)
	t2 := mul(f, z1, z2)
	t3 := add(f, x1, y1)
	t4 := add(f, x2, y2)
	t3 = mul(f, t3, t4)
	t4 = add(f, t0, t1)
	t3 = sub(f, t3, t4)
	t4 = add(f, y1, z1)
	x3 := add(f, y2, z2)
	t4 = mul(f, t4, x3)
	x3 = add(f, t1, t2)
	t4 = sub(f, t4, x3)
	x3 = add(f, x1, z1)
	y3 := add(f, x2, z2)
	x3 = mul(f, x3, y3)
	y3 = add(f, t0, t2)
	y3 = sub(f, x3, y3)
	z3 := mul(f, c.b, t2)
	x3 = sub(f, y3, z3)
	z3 = add(f, x3, x3)
	x3 = add(f, x3, z3)
	z3 = sub(f, t1, x3)
	x3 = add(f, t1, x3)
	y3 = mul(f, c.b, y3)
	t1 = add(f, t2, t2)
	t2 = add(f, t1, t2)
	y3 = sub(f, y3, t2)
	y3 = sub(f, y3, t0)
	t1 = add(f, y3, y3)
	y3 = add(f, t1, y3)
	t1 = add(f, t0, t0)
	t0 = add(f, t1, t0)
	t0 = sub(f, t0, t2)
	t1 = mul(f, t4, y3)
	t2 = mul(f, t0, y3)
	y3 = mul(f, x3, z3)
	y3 = add(f, y3, t2)
	x3 = mul(f, t3, x3)
	x3 = sub(f, x3, t1)
	z3 = mul(f, t4, z3)
	t1 = mul(f, t3, t0)
	z3 = add(f, z3, t1)
	return {x3, y3, z3}
}

// Algorithm 6 of Renes, Costello and Batina: 2a, for any a.
@(private = "file")
point_double :: proc(c: ^Curve, a: Point) -> Point {
	f := &c.p
	mul :: mont_mul
	add :: mod_add
	sub :: mod_sub
	x, y, z := a.x, a.y, a.z
	t0 := mul(f, x, x)
	t1 := mul(f, y, y)
	t2 := mul(f, z, z)
	t3 := mul(f, x, y)
	t3 = add(f, t3, t3)
	z3 := mul(f, x, z)
	z3 = add(f, z3, z3)
	y3 := mul(f, c.b, t2)
	y3 = sub(f, y3, z3)
	x3 := add(f, y3, y3)
	y3 = add(f, x3, y3)
	x3 = sub(f, t1, y3)
	y3 = add(f, t1, y3)
	y3 = mul(f, x3, y3)
	x3 = mul(f, x3, t3)
	t3 = add(f, t2, t2)
	t2 = add(f, t2, t3)
	z3 = mul(f, c.b, z3)
	z3 = sub(f, z3, t2)
	z3 = sub(f, z3, t0)
	t3 = add(f, z3, z3)
	z3 = add(f, z3, t3)
	t3 = add(f, t0, t0)
	t0 = add(f, t3, t0)
	t0 = sub(f, t0, t2)
	t0 = mul(f, t0, z3)
	y3 = add(f, y3, t0)
	t0 = mul(f, y, z)
	t0 = add(f, t0, t0)
	z3 = mul(f, t0, z3)
	x3 = sub(f, x3, z3)
	z3 = mul(f, t0, t1)
	z3 = add(f, z3, z3)
	z3 = add(f, z3, z3)
	return {x3, y3, z3}
}

@(private = "file")
modulus_init :: proc(m: Nat) -> (md: Modulus) {
	md.m = m
	// Newton's iteration doubles the correct low bits each time; an odd
	// number is its own inverse modulo 8, which gives the first three.
	inverse := m[0]
	for _ in 0 ..< 5 {
		inverse *= 2 - m[0] * inverse
	}
	md.m0i = -inverse
	x := Nat{0 = 1}
	for _ in 0 ..< LIMBS * 64 {
		x = mod_add(&md, x, x)
	}
	md.one = x
	for _ in 0 ..< LIMBS * 64 {
		x = mod_add(&md, x, x)
	}
	md.r2 = x
	return
}

@(private = "file")
nat_add :: proc(a, b: Nat) -> (r: Nat, carry: u64) {
	for i in 0 ..< LIMBS {
		sum := u128(a[i]) + u128(b[i]) + u128(carry)
		r[i], carry = u64(sum), u64(sum >> 64)
	}
	return
}

@(private = "file")
nat_sub :: proc(a, b: Nat) -> (r: Nat, borrow: u64) {
	for i in 0 ..< LIMBS {
		difference := u128(a[i]) - u128(b[i]) - u128(borrow)
		r[i], borrow = u64(difference), u64(difference >> 127)
	}
	return
}

@(private = "file")
nat_less :: proc(a, b: Nat) -> bool {
	_, borrow := nat_sub(a, b)
	return borrow == 1
}

@(private = "file")
nat_is_zero :: proc(a: Nat) -> bool {
	return a == Nat{}
}

// A big-endian unsigned integer, which must fit in 576 bits.
@(private = "file")
nat_from_bytes :: proc(data: []u8) -> (r: Nat, ok: bool) {
	data := data
	for len(data) > 0 && data[0] == 0 {
		data = data[1:]
	}
	if len(data) > LIMBS * 8 {
		return
	}
	for b, i in data {
		at := len(data) - 1 - i
		r[at / 8] |= u64(b) << uint(8 * (at % 8))
	}
	return r, true
}

@(private = "file")
nat_from_hex :: proc(text: string) -> Nat {
	data, err := hex.decode(transmute([]u8)text, context.temp_allocator)
	assert(err == nil)
	r, fits := nat_from_bytes(data)
	assert(fits)
	return r
}

// a + b mod m, for a, b < m.
@(private = "file")
mod_add :: proc(md: ^Modulus, a, b: Nat) -> Nat {
	sum, carry := nat_add(a, b)
	reduced, borrow := nat_sub(sum, md.m)
	return reduced if carry == 1 || borrow == 0 else sum
}

// a - b mod m, for a, b < m.
@(private = "file")
mod_sub :: proc(md: ^Modulus, a, b: Nat) -> Nat {
	difference, borrow := nat_sub(a, b)
	if borrow == 1 {
		difference, _ = nat_add(difference, md.m)
	}
	return difference
}

// a·b/R mod m, for a, b < m: Montgomery multiplication, interleaving the
// product and the reduction a word at a time (the "CIOS" method of Koç,
// Acar and Kaliski). Before the last subtraction the result is below 2m.
@(private = "file")
mont_mul :: proc(md: ^Modulus, a, b: Nat) -> Nat {
	t: [LIMBS + 2]u64
	for i in 0 ..< LIMBS {
		carry: u64
		for j in 0 ..< LIMBS {
			x := u128(t[j]) + u128(a[j]) * u128(b[i]) + u128(carry)
			t[j], carry = u64(x), u64(x >> 64)
		}
		x := u128(t[LIMBS]) + u128(carry)
		t[LIMBS], t[LIMBS + 1] = u64(x), u64(x >> 64)

		q := t[0] * md.m0i
		x = u128(t[0]) + u128(q) * u128(md.m[0])
		carry = u64(x >> 64)
		for j in 1 ..< LIMBS {
			x = u128(t[j]) + u128(q) * u128(md.m[j]) + u128(carry)
			t[j - 1], carry = u64(x), u64(x >> 64)
		}
		x = u128(t[LIMBS]) + u128(carry)
		t[LIMBS - 1] = u64(x)
		t[LIMBS] = t[LIMBS + 1] + u64(x >> 64)
	}
	r: Nat
	copy(r[:], t[:LIMBS])
	reduced, borrow := nat_sub(r, md.m)
	return reduced if t[LIMBS] != 0 || borrow == 0 else r
}

@(private = "file")
to_mont :: proc(md: ^Modulus, a: Nat) -> Nat {
	return mont_mul(md, a, md.r2)
}

@(private = "file")
from_mont :: proc(md: ^Modulus, a: Nat) -> Nat {
	return mont_mul(md, a, Nat{0 = 1})
}

// a⁻¹ mod m, in Montgomery form, as a^(m-2): m is prime. Zero gives zero.
@(private = "file")
mod_inv :: proc(md: ^Modulus, a: Nat) -> Nat {
	e, _ := nat_sub(md.m, Nat{0 = 2})
	result := md.one
	for bit := LIMBS * 64 - 1; bit >= 0; bit -= 1 {
		result = mont_mul(md, result, result)
		if (e[bit / 64] >> uint(bit % 64)) & 1 == 1 {
			result = mont_mul(md, result, a)
		}
	}
	return result
}

// For the tests: what the arithmetic above gives, in plain numbers.

@(private)
p521_test_mod_mul :: proc(use_order: bool, a_bytes, b_bytes: []u8) -> (product: [LIMBS * 8]u8, ok: bool) {
	c := curve_init()
	md := &c.n if use_order else &c.p
	a, a_ok := nat_from_bytes(a_bytes)
	b, b_ok := nat_from_bytes(b_bytes)
	if !a_ok || !b_ok || !nat_less(a, md.m) || !nat_less(b, md.m) {
		return
	}
	nat_to_bytes(from_mont(md, mont_mul(md, to_mont(md, a), to_mont(md, b))), product[:])
	return product, true
}

@(private)
p521_test_mod_inv :: proc(use_order: bool, a_bytes: []u8) -> (inverse: [LIMBS * 8]u8, ok: bool) {
	c := curve_init()
	md := &c.n if use_order else &c.p
	a, a_ok := nat_from_bytes(a_bytes)
	if !a_ok || !nat_less(a, md.m) {
		return
	}
	nat_to_bytes(from_mont(md, mod_inv(md, to_mont(md, a))), inverse[:])
	return inverse, true
}

@(private)
p521_test_point_valid :: proc(point: []u8) -> bool {
	c := curve_init()
	_, ok := point_decode(&c, point)
	return ok
}

// k·G, or false for the point at infinity; x and y are big-endian.
@(private)
p521_test_scalar_mul :: proc(k_bytes: []u8) -> (x, y: [LIMBS * 8]u8, finite: bool) {
	c := curve_init()
	k, ok := nat_from_bytes(k_bytes)
	assert(ok)
	p := double_scalar_mul(&c, k, {}, c.g)
	if nat_is_zero(p.z) {
		return
	}
	assert(on_curve(&c, p))
	z_inv := mod_inv(&c.p, p.z)
	nat_to_bytes(from_mont(&c.p, mont_mul(&c.p, p.x, z_inv)), x[:])
	nat_to_bytes(from_mont(&c.p, mont_mul(&c.p, p.y, z_inv)), y[:])
	return x, y, true
}

// Whether doubling a point and adding it to itself agree, for k·G.
@(private)
p521_test_double_is_add :: proc(k_bytes: []u8) -> bool {
	c := curve_init()
	k, _ := nat_from_bytes(k_bytes)
	p := double_scalar_mul(&c, k, {}, c.g)
	doubled, added := point_double(&c, p), point_add(&c, p, p)
	// Projective: equal if X1·Z2 = X2·Z1 and Y1·Z2 = Y2·Z1.
	f := &c.p
	return mont_mul(f, doubled.x, added.z) == mont_mul(f, added.x, doubled.z) &&
		mont_mul(f, doubled.y, added.z) == mont_mul(f, added.y, doubled.z)
}

@(private = "file")
nat_to_bytes :: proc(a: Nat, out: []u8) {
	for i in 0 ..< len(out) {
		at := len(out) - 1 - i
		out[i] = u8(a[at / 8] >> uint(8 * (at % 8)))
	}
}
