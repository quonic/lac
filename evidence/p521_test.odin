// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:bytes"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/hex"
import "core:math/big"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"

// Signatures openssl made with p521-root's key; see testdata/chains/generate.
@(private = "file")
SIGNATURES :: #load("testdata/chains/p521-signatures", string)
@(private = "file")
P521_ROOT :: #load("testdata/chains/p521-root.der")

@(private = "file")
P :: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
@(private = "file")
N :: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
@(private = "file")
GX :: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
@(private = "file")
GY :: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"

@(private = "file")
Vector :: struct {
	algorithm:          hash.Algorithm,
	message, signature: []u8,
}

@(private = "file")
vectors :: proc() -> []Vector {
	list := make([dynamic]Vector, context.temp_allocator)
	text := SIGNATURES
	for line in strings.split_lines_iterator(&text) {
		fields := strings.split(line, " ", context.temp_allocator)
		assert(len(fields) == 3)
		v: Vector
		switch fields[0] {
		case "sha256":
			v.algorithm = .SHA256
		case "sha384":
			v.algorithm = .SHA384
		case "sha512":
			v.algorithm = .SHA512
		case:
			panic("unknown hash")
		}
		v.message = from_hex(fields[1])
		v.signature = from_hex(fields[2])
		append(&list, v)
	}
	return list[:]
}

@(private = "file")
from_hex :: proc(text: string) -> []u8 {
	data, err := hex.decode(transmute([]u8)text, context.temp_allocator)
	assert(err == nil)
	return data
}

@(private = "file")
root_key :: proc() -> []u8 {
	certificate, err := x509.parse(P521_ROOT, context.temp_allocator)
	assert(err == .None)
	assert(certificate.public_key_algorithm == .ECDSA_P521)
	return certificate.ec_point
}

// 0x04, Gx, Gy: the key whose private key is 1.
@(private = "file")
generator_key :: proc() -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x04)
	append(&b, ..from_hex(GX))
	append(&b, ..from_hex(GY))
	return b[:]
}

// A DER ECDSA-Sig-Value of r and s, given big-endian.
@(private = "file")
der_signature :: proc(r, s: []u8) -> []u8 {
	integer :: proc(b: ^[dynamic]u8, value: []u8) {
		value := value
		for len(value) > 1 && value[0] == 0 && value[1] < 0x80 {
			value = value[1:]
		}
		pad := len(value) > 0 && value[0] >= 0x80
		append(b, 0x02, u8(len(value) + int(pad)))
		if pad {
			append(b, 0)
		}
		append(b, ..value)
	}
	body := make([dynamic]u8, context.temp_allocator)
	integer(&body, r)
	integer(&body, s)
	out := make([dynamic]u8, context.temp_allocator)
	append(&out, 0x30)
	if len(body) >= 0x80 {
		append(&out, 0x81)
	}
	append(&out, u8(len(body)))
	append(&out, ..body[:])
	return out[:]
}

@(private = "file")
digest_of :: proc(algorithm: hash.Algorithm, message: []u8) -> []u8 {
	digest := make([]u8, hash.DIGEST_SIZES[algorithm], context.temp_allocator)
	hash.hash_bytes_to_buffer(algorithm, message, digest)
	return digest
}

@(private = "file")
parse_signature :: proc(signature: []u8) -> (r, s: []u8) {
	// SEQUENCE, length (one or two bytes), INTEGER r, INTEGER s.
	at := 2 if signature[1] < 0x80 else 3
	r_len := int(signature[at + 1])
	r = signature[at + 2:][:r_len]
	at += 2 + r_len
	s_len := int(signature[at + 1])
	s = signature[at + 2:][:s_len]
	return
}

@(test)
openssl_p521_signatures_verify :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := root_key()
	list := vectors()
	testing.expect_value(t, len(list), 20)
	for v in list {
		testing.expect(t, p521_verify_asn1(key, v.algorithm, v.message, v.signature))
	}
}

@(test)
a_changed_message_or_signature_does_not_verify :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := root_key()
	for v in vectors() {
		message := slice.clone(v.message)
		append_elem := make([dynamic]u8, context.temp_allocator)
		append(&append_elem, ..message)
		append(&append_elem, 0)
		testing.expect(t, !p521_verify_asn1(key, v.algorithm, append_elem[:], v.signature))
		if len(message) > 0 {
			message[0] ~= 0x01
			testing.expect(t, !p521_verify_asn1(key, v.algorithm, message, v.signature))
		}

		// The wrong hash.
		other: hash.Algorithm = .SHA256 if v.algorithm != .SHA256 else .SHA512
		testing.expect(t, !p521_verify_asn1(key, other, v.message, v.signature))

		// A bit of r, then of s, flipped.
		r, s := parse_signature(v.signature)
		for i in 0 ..< 2 {
			tampered_r, tampered_s := slice.clone(r), slice.clone(s)
			target := tampered_r if i == 0 else tampered_s
			target[len(target) - 1] ~= 0x01
			testing.expect(t, !p521_verify_asn1(key, v.algorithm, v.message, der_signature(tampered_r, tampered_s)))
		}
		// r and s as given, through the digest entry point, still verify.
		testing.expect(t, p521_verify_digest(key, digest_of(v.algorithm, v.message), r, s))
		// Swapped, they do not.
		testing.expect(t, !p521_verify_digest(key, digest_of(v.algorithm, v.message), s, r))
	}
}

@(test)
another_key_does_not_verify :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	wrong := generator_key()
	for v in vectors() {
		testing.expect(t, !p521_verify_asn1(wrong, v.algorithm, v.message, v.signature))
	}
	// Nor does a P-384 or P-256 sized point, or one that is not on the curve.
	key := root_key()
	v := vectors()[0]
	testing.expect(t, !p521_verify_asn1(key[:97], v.algorithm, v.message, v.signature))
	off := slice.clone(key)
	off[len(off) - 1] ~= 0x01
	testing.expect(t, !p521_verify_asn1(off, v.algorithm, v.message, v.signature))
	compressed := slice.clone(key)
	compressed[0] = 0x02
	testing.expect(t, !p521_verify_asn1(compressed, v.algorithm, v.message, v.signature))
}

@(test)
only_points_on_the_curve_are_keys :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := root_key()
	testing.expect(t, p521_test_point_valid(key))
	testing.expect(t, p521_test_point_valid(generator_key()))

	// y changed, x changed, and y replaced by p - y, which is -Q and fine.
	for at in ([]int{len(key) - 1, 1 + P521_SIZE - 1}) {
		changed := slice.clone(key)
		changed[at] ~= 0x01
		testing.expect(t, !p521_test_point_valid(changed))
	}
	negated := make([dynamic]u8, context.temp_allocator)
	append(&negated, ..key[:1 + P521_SIZE])
	y := big_sub_bytes(from_hex(P), key[1 + P521_SIZE:])
	for _ in len(y) ..< P521_SIZE {
		append(&negated, 0)
	}
	append(&negated, ..y)
	testing.expect(t, p521_test_point_valid(negated[:]))

	// Coordinates of p or more, even where they are on the curve modulo p.
	g := generator_key()
	shifted := make([dynamic]u8, context.temp_allocator)
	append(&shifted, 0x04)
	append(&shifted, ..big_add_bytes(from_hex(GX), from_hex(P)))
	append(&shifted, ..g[1 + P521_SIZE:])
	testing.expect_value(t, len(shifted), 1 + 2 * P521_SIZE)
	testing.expect(t, !p521_test_point_valid(shifted[:]))

	// The wrong length, the wrong form, and the point at infinity.
	testing.expect(t, !p521_test_point_valid(key[:len(key) - 1]))
	testing.expect(t, !p521_test_point_valid([]u8{0}))
	zeros := make([]u8, 1 + 2 * P521_SIZE, context.temp_allocator)
	zeros[0] = 0x04
	testing.expect(t, !p521_test_point_valid(zeros))
}

@(test)
r_and_s_out_of_range_do_not_verify :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := root_key()
	v := vectors()[0]
	digest := digest_of(v.algorithm, v.message)
	r, s := parse_signature(v.signature)
	n := from_hex(N)
	zero := []u8{0}
	one := []u8{1}

	n_plus_r := big_add_bytes(n, r)
	n_plus_s := big_add_bytes(n, s)
	too_long := make([]u8, 67, context.temp_allocator)
	too_long[0] = 1

	cases := [][2][]u8 {
		{zero, s},
		{r, zero},
		{n, s},
		{r, n},
		// r + n and s + n are the same modulo n, and must still be refused.
		{n_plus_r, s},
		{r, n_plus_s},
		{too_long, s},
		{r, too_long},
		{one, one},
	}
	for c in cases {
		testing.expect(t, !p521_verify_digest(key, digest, c[0], c[1]))
		testing.expect(t, !p521_verify_asn1(key, v.algorithm, v.message, der_signature(c[0], c[1])))
	}

	// Not DER: a negative r, trailing bytes, and a missing s.
	negative := make([dynamic]u8, context.temp_allocator)
	append(&negative, 0x30, 0x06, 0x02, 0x01, 0xff, 0x02, 0x01, 0x01)
	testing.expect(t, !p521_verify_asn1(key, v.algorithm, v.message, negative[:]))
	trailing := make([dynamic]u8, context.temp_allocator)
	append(&trailing, ..v.signature)
	append(&trailing, 0)
	testing.expect(t, !p521_verify_asn1(key, v.algorithm, v.message, trailing[:]))
	missing := []u8{0x30, 0x03, 0x02, 0x01, 0x01}
	testing.expect(t, !p521_verify_asn1(key, v.algorithm, v.message, missing))
}

// With the key G (private key 1), r = n - e and s = 1 make u1·G + u2·Q =
// (e + r)·G = n·G, the point at infinity, which has no x to compare with r.
@(test)
a_signature_that_sums_to_infinity_does_not_verify :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := generator_key()
	message := transmute([]u8)string("infinity")
	digest := digest_of(.SHA512, message)
	r := big_sub_bytes(from_hex(N), digest)
	testing.expect(t, !p521_verify_digest(key, digest, r, []u8{1}))
	testing.expect(t, !p521_verify_asn1(key, .SHA512, message, der_signature(r, []u8{1})))

	// The point at infinity as a key: SEC 1 encodes it as one zero byte, and
	// (0, 0), which is not on the curve, is sometimes used for it.
	testing.expect(t, !p521_verify_digest([]u8{0}, digest, r, []u8{1}))
	zeros := make([]u8, 1 + 2 * P521_SIZE, context.temp_allocator)
	zeros[0] = 0x04
	testing.expect(t, !p521_verify_digest(zeros, digest, r, []u8{1}))
}

// A signature made here with the private key 1: r is the x of k·G mod n
// and s = (e + r)/k mod n. It checks the verifier end to end without
// openssl, against the scalar multiplication and arithmetic tested below.
@(test)
a_signature_made_with_a_known_key_verifies :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := generator_key()
	digest := digest_of(.SHA512, transmute([]u8)string("known key"))
	k := from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	x, _, finite := p521_test_scalar_mul(k)
	testing.expect(t, finite)
	n := from_hex(N)
	r := big_mod_bytes(x[:], n)
	k_inv, _ := p521_test_mod_inv(true, k)
	e_plus_r := big_mod_bytes(big_add_bytes(digest, r), n)
	s, _ := p521_test_mod_mul(true, e_plus_r, k_inv[:])
	testing.expect(t, p521_verify_digest(key, digest, r, s[:]))
	s[len(s) - 1] ~= 1
	testing.expect(t, !p521_verify_digest(key, digest, r, s[:]))
}

@(test)
p521_scalar_multiplication :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	gx, gy := from_hex(GX), from_hex(GY)
	n := from_hex(N)

	x, y, finite := p521_test_scalar_mul([]u8{1})
	testing.expect(t, finite && bytes.equal(trim(x[:]), trim(gx)) && bytes.equal(trim(y[:]), trim(gy)))

	_, _, finite = p521_test_scalar_mul(n)
	testing.expect(t, !finite, "n·G is the point at infinity")
	_, _, finite = p521_test_scalar_mul([]u8{0})
	testing.expect(t, !finite, "0·G is the point at infinity")

	// (n-1)·G = -G = (Gx, p - Gy).
	x, y, finite = p521_test_scalar_mul(big_sub_bytes(n, []u8{1}))
	testing.expect(t, finite && bytes.equal(trim(x[:]), trim(gx)))
	testing.expect(t, bytes.equal(trim(y[:]), trim(big_sub_bytes(from_hex(P), gy))))

	// (n+1)·G = G: the order is n.
	x, _, finite = p521_test_scalar_mul(big_add_bytes(n, []u8{1}))
	testing.expect(t, finite && bytes.equal(trim(x[:]), trim(gx)))

	// 2·G by doubling and by adding agree, and 2·G + G = 3·G.
	for k in ([]u8{1, 2, 3, 0x55, 0xff}) {
		testing.expect(t, p521_test_double_is_add([]u8{k}))
	}
	x3, _, _ := p521_test_scalar_mul([]u8{3})
	x5, _, _ := p521_test_scalar_mul([]u8{5})
	testing.expect(t, !bytes.equal(x3[:], x5[:]))
}

@(test)
p521_arithmetic_agrees_with_math_big :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	for use_order in ([]bool{false, true}) {
		m := from_hex(N if use_order else P)
		m_minus_1 := big_sub_bytes(m, []u8{1})
		edge := [][]u8{{0}, {1}, {2}, m_minus_1, big_sub_bytes(m, []u8{2})}
		values := make([dynamic][]u8, context.temp_allocator)
		append(&values, ..edge)
		for _ in 0 ..< 200 {
			random := make([]u8, 66, context.temp_allocator)
			_ = rand.read(random)
			random[0] &= 0x01
			append(&values, big_mod_bytes(random, m))
		}
		for a, i in values {
			b := values[(i * 7 + 3) % len(values)]
			got, ok := p521_test_mod_mul(use_order, a, b)
			testing.expect(t, ok)
			testing.expect(t, bytes.equal(trim(got[:]), trim(big_mul_mod_bytes(a, b, m))))
			if trim(a)[0] != 0 {
				inverse, _ := p521_test_mod_inv(use_order, a)
				product, _ := p521_test_mod_mul(use_order, a, inverse[:])
				testing.expect(t, bytes.equal(trim(product[:]), []u8{1}))
			}
		}
		// Values not below the modulus are refused.
		_, ok := p521_test_mod_mul(use_order, m, []u8{1})
		testing.expect(t, !ok)
	}
}

@(private = "file")
trim :: proc(data: []u8) -> []u8 {
	data := data
	for len(data) > 1 && data[0] == 0 {
		data = data[1:]
	}
	return data
}

// core:math/big, as a reference: a + b, a - b, a mod m and a·b mod m,
// big-endian.

@(private = "file")
big_op :: proc(op: enum {
		Add,
		Sub,
		Mod,
		Mul_Mod,
	}, a, b: []u8, m: []u8 = nil) -> []u8 {
	x, y, z, result := &big.Int{}, &big.Int{}, &big.Int{}, &big.Int{}
	assert(big.int_from_bytes_big(x, a) == nil)
	assert(big.int_from_bytes_big(y, b) == nil)
	switch op {
	case .Add:
		assert(big.add(result, x, y) == nil)
	case .Sub:
		assert(big.sub(result, x, y) == nil)
	case .Mod:
		assert(big.int_mod(result, x, y) == nil)
	case .Mul_Mod:
		assert(big.int_from_bytes_big(z, m) == nil)
		assert(big.int_mulmod(result, x, y, z) == nil)
	}
	size, err := big.int_to_bytes_size(result)
	assert(err == nil)
	out := make([]u8, max(size, 1), context.temp_allocator)
	assert(big.int_to_bytes_big(result, out) == nil)
	big.destroy(x, y, z, result)
	return out
}

@(private = "file")
big_add_bytes :: proc(a, b: []u8) -> []u8 {return big_op(.Add, a, b)}
@(private = "file")
big_sub_bytes :: proc(a, b: []u8) -> []u8 {return big_op(.Sub, a, b)}
@(private = "file")
big_mod_bytes :: proc(a, m: []u8) -> []u8 {return big_op(.Mod, a, m)}
@(private = "file")
big_mul_mod_bytes :: proc(a, b, m: []u8) -> []u8 {return big_op(.Mul_Mod, a, b, m)}
