// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// Credential activation: how a receiver learns that the TPM signing quotes
// (by its AK) is the TPM whose endorsement key (EK) the maker certified.
//
// The receiver encrypts a secret to the EK, bound to the AK's name, as
// TPM2_MakeCredential would (TPM 2.0 specification, part 1, section 24). A
// TPM gives the secret back through TPM2_ActivateCredential only if it holds
// the EK's private part and has a loaded key of that name. The name is a
// digest of the key's whole public area, which the receiver rebuilds here
// from the AK's point and the template lacd makes it from: so a secret given
// back also says that the AK is a restricted signing key made inside that
// TPM, one that cannot leave it.

import "core:crypto"
import "core:crypto/aes"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:crypto/hmac"
import "core:crypto/rsa"
import "core:strings"

TPM_ALG_SHA384 :: 0x000c
TPM_ALG_AES :: 0x0006
TPM_ALG_CFB :: 0x0043
TPM_ALG_ECDSA :: 0x0018

// The AK's attributes: it cannot leave the TPM or be moved under another
// parent, the TPM made its secret part, it is used with an empty password,
// and it signs only what the TPM itself produced.
AK_ATTRIBUTES :: 1 << 1 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 16 | 1 << 18

// The size of the secret a receiver has the TPM give back.
CREDENTIAL_SECRET_SIZE :: 32

// The NV indices of the EKs' certificates, which also name the EKs'
// templates in a challenge, so that lacd knows which EK to make.
EK_NV_L1 :: 0x01c00002
EK_NV_L2 :: 0x01c0000a
EK_NV_H3 :: 0x01c00016

@(private = "file")
put_be :: proc(b: ^[dynamic]u8, value: u64, size: int) {
	for i := size - 1; i >= 0; i -= 1 {
		append(b, u8(value >> (8 * uint(i))))
	}
}

@(private = "file")
put_sized :: proc(b: ^[dynamic]u8, data: []u8) {
	put_be(b, u64(len(data)), 2)
	append(b, ..data)
}

// The AK's public area (a TPMT_PUBLIC) as lacd has the TPM make it. With no
// point, the coordinates are left empty, for the TPM to fill in; with one, it
// is the area of the key with that point (0x04 and its two coordinates).
ak_public :: proc(point: []u8, allocator := context.allocator) -> []u8 {
	p := make([dynamic]u8, allocator)
	put_be(&p, TPM_ALG_ECC, 2)
	put_be(&p, TPM_ALG_SHA256, 2)
	put_be(&p, AK_ATTRIBUTES, 4)
	put_be(&p, 0, 2) // no policy
	put_be(&p, TPM_ALG_NULL, 2) // not an encryption key
	put_be(&p, TPM_ALG_ECDSA, 2)
	put_be(&p, TPM_ALG_SHA256, 2)
	put_be(&p, TPM_ECC_NIST_P256, 2)
	put_be(&p, TPM_ALG_NULL, 2) // no key derivation
	if len(point) == AK_SIZE {
		put_sized(&p, point[1:1 + COORDINATE_SIZE])
		put_sized(&p, point[1 + COORDINATE_SIZE:])
	} else {
		put_be(&p, 0, 2)
		put_be(&p, 0, 2)
	}
	return p[:]
}

COORDINATE_SIZE :: 32

// A TPM object's name: its name algorithm and the digest of its public area
// by that algorithm. The AK's is SHA-256.
ak_name :: proc(point: []u8, allocator := context.allocator) -> []u8 {
	public := ak_public(point, context.temp_allocator)
	name := make([]u8, 2 + 32, allocator)
	name[0], name[1] = u8(TPM_ALG_SHA256 >> 8), u8(TPM_ALG_SHA256 & 0xff)
	hash.hash_bytes_to_buffer(.SHA256, public, name[2:])
	return name
}

// The NV index that names the template an EK was made from, or 0 if it is
// not one of those lacd makes.
ek_nv_index :: proc(p: Tpm_Public) -> u32 {
	switch {
	case p.type == TPM_ALG_RSA && p.name_alg == TPM_ALG_SHA256:
		return EK_NV_L1
	case p.type == TPM_ALG_ECC && p.curve == TPM_ECC_NIST_P256 && p.name_alg == TPM_ALG_SHA256:
		return EK_NV_L2
	case p.type == TPM_ALG_ECC && p.curve == TPM_ECC_NIST_P384 && p.name_alg == TPM_ALG_SHA384:
		return EK_NV_H3
	}
	return 0
}

@(private = "file")
hash_algorithm :: proc(name_alg: u16) -> (hash.Algorithm, int) {
	switch name_alg {
	case TPM_ALG_SHA256:
		return .SHA256, 32
	case TPM_ALG_SHA384:
		return .SHA384, 48
	}
	return .Invalid, 0
}

// The TPM's key derivation function with HMAC (part 1, section 11.4.10.2).
kdfa :: proc(algorithm: hash.Algorithm, key: []u8, label: string, context_u, context_v: []u8, bits: int, allocator := context.allocator) -> []u8 {
	out := make([]u8, bits / 8, allocator)
	block := make([]u8, hash.DIGEST_SIZES[algorithm], context.temp_allocator)
	filled := 0
	for counter := u32(1); filled < len(out); counter += 1 {
		ctx: hmac.Context
		hmac.init(&ctx, algorithm, key)
		number := [4]u8{u8(counter >> 24), u8(counter >> 16), u8(counter >> 8), u8(counter)}
		hmac.update(&ctx, number[:])
		hmac.update(&ctx, transmute([]u8)label)
		hmac.update(&ctx, {0})
		hmac.update(&ctx, context_u)
		hmac.update(&ctx, context_v)
		size := [4]u8{u8(bits >> 24), u8(bits >> 16), u8(bits >> 8), u8(bits)}
		hmac.update(&ctx, size[:])
		hmac.final(&ctx, block)
		filled += copy(out[filled:], block)
	}
	return out
}

// The TPM's key derivation function for a shared ECDH secret `z` (part 1,
// section 11.4.10.3).
kdfe :: proc(algorithm: hash.Algorithm, z: []u8, label: string, party_u, party_v: []u8, bits: int, allocator := context.allocator) -> []u8 {
	out := make([]u8, bits / 8, allocator)
	block := make([]u8, hash.DIGEST_SIZES[algorithm], context.temp_allocator)
	filled := 0
	for counter := u32(1); filled < len(out); counter += 1 {
		ctx: hash.Context
		hash.init(&ctx, algorithm)
		number := [4]u8{u8(counter >> 24), u8(counter >> 16), u8(counter >> 8), u8(counter)}
		hash.update(&ctx, number[:])
		hash.update(&ctx, z)
		hash.update(&ctx, transmute([]u8)label)
		hash.update(&ctx, {0})
		hash.update(&ctx, party_u)
		hash.update(&ctx, party_v)
		hash.final(&ctx, block)
		filled += copy(out[filled:], block)
	}
	return out
}

// AES in CFB mode with a zero IV, as the TPM protects a credential with.
// Decrypting is the same with `decrypt` set.
aes_cfb :: proc(key: []u8, data: []u8, decrypt := false, allocator := context.allocator) -> []u8 {
	ctx: aes.Context_ECB
	aes.init_ecb(&ctx, key)
	defer aes.reset_ecb(&ctx)
	out := make([]u8, len(data), allocator)
	feedback: [aes.BLOCK_SIZE]u8
	stream: [aes.BLOCK_SIZE]u8
	for start := 0; start < len(data); start += aes.BLOCK_SIZE {
		aes.encrypt_ecb(&ctx, stream[:], feedback[:])
		end := min(start + aes.BLOCK_SIZE, len(data))
		for i in start ..< end {
			out[i] = data[i] ~ stream[i - start]
		}
		copy(feedback[:], (data if decrypt else out)[start:end])
	}
	return out
}

// A challenge for the TPM holding the EK `ek_public` (a TPMT_PUBLIC) to give
// `secret` back, if it also holds the key named `name`. What lacd is handed:
// the NV index naming the EK's template, then the credential blob (a
// TPM2B_ID_OBJECT) and the seed encrypted to the EK (a
// TPM2B_ENCRYPTED_SECRET), as TPM2_ActivateCredential takes them.
make_credential :: proc(ek_public: []u8, name: []u8, secret: []u8, allocator := context.allocator) -> (challenge: []u8, problem: string) {
	ek, parsed := parse_tpm_public(ek_public)
	if !parsed {
		return nil, "malformed endorsement key"
	}
	nv_index := ek_nv_index(ek)
	algorithm, digest_size := hash_algorithm(ek.name_alg)
	if nv_index == 0 || algorithm == .Invalid || ek.symmetric != TPM_ALG_AES || ek.symmetric_mode != TPM_ALG_CFB ||
	   (ek.symmetric_bits != 128 && ek.symmetric_bits != 256) {
		return nil, "not an endorsement key lac makes"
	}
	if len(secret) == 0 || len(secret) > digest_size {
		return nil, "secret of the wrong size"
	}

	// The seed, and how the TPM is to recover it.
	seed: []u8
	encrypted_seed := make([dynamic]u8, context.temp_allocator)
	switch ek.type {
	case TPM_ALG_RSA:
		exponent := ek.rsa_exponent if ek.rsa_exponent != 0 else 65537
		e := [3]u8{u8(exponent >> 16), u8(exponent >> 8), u8(exponent)}
		key: rsa.Public_Key
		if !rsa.public_key_set_bytes(&key, ek.rsa_n, e[:]) {
			return nil, "malformed endorsement key"
		}
		defer rsa.public_key_clear(&key)
		seed = make([]u8, digest_size, context.temp_allocator)
		crypto.rand_bytes(seed)
		resize(&encrypted_seed, rsa.public_key_size(&key))
		if !rsa.encrypt_oaep(&key, algorithm, seed, encrypted_seed[:], transmute([]u8)string("IDENTITY\x00")) {
			return nil, "malformed endorsement key"
		}
	case TPM_ALG_ECC:
		curve: ecdh.Curve = .SECP256R1 if ek.curve == TPM_ECC_NIST_P256 else .SECP384R1
		size := 32 if curve == .SECP256R1 else 48
		if len(ek.ecc_x) > size || len(ek.ecc_y) > size {
			return nil, "malformed endorsement key"
		}
		point := make([]u8, 1 + 2 * size, context.temp_allocator)
		point[0] = 0x04
		copy(point[1 + size - len(ek.ecc_x):], ek.ecc_x)
		copy(point[1 + 2 * size - len(ek.ecc_y):], ek.ecc_y)
		key: ecdh.Public_Key
		if !ecdh.public_key_set_bytes(&key, curve, point) {
			return nil, "malformed endorsement key"
		}
		defer ecdh.public_key_clear(&key)
		ephemeral: ecdh.Private_Key
		if !ecdh.private_key_generate(&ephemeral, curve) {
			return nil, "no randomness"
		}
		defer ecdh.private_key_clear(&ephemeral)
		z := make([]u8, size, context.temp_allocator)
		if !ecdh.ecdh(&ephemeral, &key, z) {
			return nil, "malformed endorsement key"
		}
		mine := make([]u8, 1 + 2 * size, context.temp_allocator)
		ecdh.private_key_public_bytes(&ephemeral, mine)
		x, y := mine[1:1 + size], mine[1 + size:]
		seed = kdfe(algorithm, z, "IDENTITY", x, point[1:1 + size], digest_size * 8, context.temp_allocator)
		// The TPMS_ECC_POINT of the ephemeral key.
		put_sized(&encrypted_seed, x)
		put_sized(&encrypted_seed, y)
	case:
		return nil, "malformed endorsement key"
	}

	// The secret, encrypted and then bound to the name.
	plain := make([dynamic]u8, context.temp_allocator)
	put_sized(&plain, secret)
	storage := kdfa(algorithm, seed, "STORAGE", name, nil, int(ek.symmetric_bits), context.temp_allocator)
	encrypted := aes_cfb(storage, plain[:], false, context.temp_allocator)
	integrity := kdfa(algorithm, seed, "INTEGRITY", nil, nil, digest_size * 8, context.temp_allocator)
	outer := make([]u8, digest_size, context.temp_allocator)
	{
		ctx: hmac.Context
		hmac.init(&ctx, algorithm, integrity)
		hmac.update(&ctx, encrypted)
		hmac.update(&ctx, name)
		hmac.final(&ctx, outer)
	}

	b := make([dynamic]u8, allocator)
	put_be(&b, u64(nv_index), 4)
	put_be(&b, u64(2 + len(outer) + len(encrypted)), 2)
	put_sized(&b, outer)
	append(&b, ..encrypted)
	put_sized(&b, encrypted_seed[:])
	return b[:], ""
}

// The parts of a challenge, for lacd to hand to the TPM.
Challenge :: struct {
	nv_index:       u32,
	// Each still with its size in front, as the TPM takes it.
	credential:     []u8,
	encrypted_seed: []u8,
}

parse_challenge :: proc(data: []u8) -> (c: Challenge, ok: bool) {
	r := Reader{data, true}
	c.nv_index = u32(take_number(&r, 4))
	start := r.data
	take_sized(&r)
	c.credential = start[:len(start) - len(r.data)]
	start = r.data
	take_sized(&r)
	c.encrypted_seed = start[:len(start) - len(r.data)]
	ok = r.ok && len(r.data) == 0 && len(c.credential) > 2 && len(c.encrypted_seed) > 2
	return
}

// The secret a challenge is made with, for the AK with the point `ak` and
// the EK with the public area `ek`: 16 random bytes, then the first 16 of
// the SHA-256 of a label, those bytes, the AK and the EK. The TPM gives back
// whatever it is handed; the second half lets a receiver that kept only the
// answer tell, from it alone, which AK and EK it was made for (answer_is_for),
// so that an answer is not counted for another EK sent with the same AK. The
// machine never sees the answer before it answers, and 128 random bits are
// more than it can guess.
challenge_secret :: proc(ak, ek: []u8, allocator := context.allocator) -> []u8 {
	secret := make([]u8, CREDENTIAL_SECRET_SIZE, allocator)
	crypto.rand_bytes(secret[:CREDENTIAL_SECRET_SIZE / 2])
	tag := answer_tag(secret[:CREDENTIAL_SECRET_SIZE / 2], ak, ek)
	copy(secret[CREDENTIAL_SECRET_SIZE / 2:], tag[:])
	return secret
}

// Whether `answer` is a secret challenge_secret made for this AK and EK.
// One made otherwise, by a lac-verify from before it was bound to them say,
// is not.
answer_is_for :: proc(answer, ak, ek: []u8) -> bool {
	if len(answer) != CREDENTIAL_SECRET_SIZE {
		return false
	}
	tag := answer_tag(answer[:CREDENTIAL_SECRET_SIZE / 2], ak, ek)
	return crypto.compare_constant_time(answer[CREDENTIAL_SECRET_SIZE / 2:], tag[:CREDENTIAL_SECRET_SIZE / 2]) == 1
}

@(private = "file")
ANSWER_LABEL :: "lac activation answer"

@(private = "file")
answer_tag :: proc(random, ak, ek: []u8) -> (tag: Digest) {
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	hash.update(&ctx, transmute([]u8)string(ANSWER_LABEL))
	hash.update(&ctx, random)
	hash.update(&ctx, ak)
	hash.update(&ctx, ek)
	hash.final(&ctx, tag[:])
	return
}

// lacd's reply to "activate <challenge>".
ACTIVATION_VERSION :: 1

@(private = "file")
ACTIVATION_PREFIX :: `{"type":"activation","version":1,"secret":"`

write_activation :: proc(b: ^strings.Builder, secret: []u8) {
	strings.write_string(b, ACTIVATION_PREFIX)
	strings.write_string(b, to_hex(secret))
	strings.write_string(b, `"}`)
}

// Whether lacd's reply gives back `answer`, the secret the challenge was
// made with.
check_activation :: proc(reply: string, answer: []u8) -> (valid: bool, problem: string) {
	line := strings.trim_right(reply, "\n")
	if !strings.has_prefix(line, ACTIVATION_PREFIX) || !strings.has_suffix(line, `"}`) {
		return false, "malformed"
	}
	given := line[len(ACTIVATION_PREFIX):len(line) - 2]
	secret := make([]u8, len(answer), context.temp_allocator)
	if !from_hex(given, secret) {
		return false, "secret does not match"
	}
	if crypto.compare_constant_time(secret, answer) != 1 {
		return false, "secret does not match"
	}
	return true, ""
}
