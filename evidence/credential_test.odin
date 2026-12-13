// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:crypto"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:crypto/hmac"
import "core:crypto/rsa"
import "core:testing"

@(private = "file")
put_be :: proc(b: ^[dynamic]u8, value: u64, size: int) {
	for i := size - 1; i >= 0; i -= 1 {
		append(b, u8(value >> (8 * uint(i))))
	}
}

// An EK's public area for one of the templates lacd makes EKs from, with a
// key the test holds the private part of.
@(private = "file")
ek_area :: proc(template: string, key: []u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	high := template == "H-3"
	put_be(&b, TPM_ALG_RSA if template == "L-1" else TPM_ALG_ECC, 2)
	put_be(&b, TPM_ALG_SHA384 if high else TPM_ALG_SHA256, 2)
	put_be(&b, 0x000300f2 if high else 0x000300b2, 4)
	put_be(&b, 48 if high else 32, 2)
	append(&b, ..make([]u8, 48 if high else 32, context.temp_allocator))
	put_be(&b, TPM_ALG_AES, 2)
	put_be(&b, 256 if high else 128, 2)
	put_be(&b, TPM_ALG_CFB, 2)
	put_be(&b, TPM_ALG_NULL, 2)
	switch template {
	case "L-1":
		put_be(&b, 2048, 2)
		put_be(&b, 0, 4)
		put_be(&b, u64(len(key)), 2)
		append(&b, ..key)
	case:
		put_be(&b, TPM_ECC_NIST_P384 if high else TPM_ECC_NIST_P256, 2)
		put_be(&b, TPM_ALG_NULL, 2)
		size := (len(key) - 1) / 2
		put_be(&b, u64(size), 2)
		append(&b, ..key[1:1 + size])
		put_be(&b, u64(size), 2)
		append(&b, ..key[1 + size:])
	}
	return b[:]
}

// What TPM2_ActivateCredential does with a challenge, done with the EK's
// private part held here: nil if the TPM would refuse it.
@(private = "file")
activate :: proc(challenge: []u8, name: []u8, rsa_key: ^rsa.Private_Key, ecc_key: ^ecdh.Private_Key) -> []u8 {
	c, ok := parse_challenge(challenge)
	if !ok {
		return nil
	}
	algorithm: hash.Algorithm = .SHA384 if c.nv_index == EK_NV_H3 else .SHA256
	digest_size := hash.DIGEST_SIZES[algorithm]
	key_bits := 256 if c.nv_index == EK_NV_H3 else 128

	encrypted_seed := c.encrypted_seed[2:]
	seed: []u8
	if rsa_key != nil {
		buffer := make([]u8, 256, context.temp_allocator)
		seed, ok = rsa.decrypt_oaep(rsa_key, algorithm, encrypted_seed, buffer, transmute([]u8)string("IDENTITY\x00"))
		if !ok {
			return nil
		}
	} else {
		r := Reader{encrypted_seed, true}
		x := take_sized(&r)
		y := take_sized(&r)
		point := make([dynamic]u8, context.temp_allocator)
		append(&point, 0x04)
		append(&point, ..x)
		append(&point, ..y)
		theirs: ecdh.Public_Key
		if !r.ok || !ecdh.public_key_set_bytes(&theirs, ecdh.curve(ecc_key), point[:]) {
			return nil
		}
		z := make([]u8, len(x), context.temp_allocator)
		if !ecdh.ecdh(ecc_key, &theirs, z) {
			return nil
		}
		mine := make([]u8, len(point), context.temp_allocator)
		ecdh.private_key_public_bytes(ecc_key, mine)
		seed = kdfe(algorithm, z, "IDENTITY", x, mine[1:1 + len(x)], digest_size * 8, context.temp_allocator)
	}

	r := Reader{c.credential[2:], true}
	outer := take_sized(&r)
	encrypted := r.data
	integrity := kdfa(algorithm, seed, "INTEGRITY", nil, nil, digest_size * 8, context.temp_allocator)
	message := make([dynamic]u8, context.temp_allocator)
	append(&message, ..encrypted)
	append(&message, ..name)
	if !r.ok || !hmac.verify(algorithm, outer, message[:], integrity) {
		return nil
	}
	storage := kdfa(algorithm, seed, "STORAGE", name, nil, key_bits, context.temp_allocator)
	plain := aes_cfb(storage, encrypted, true, context.temp_allocator)
	pr := Reader{plain, true}
	secret := take_sized(&pr)
	if !pr.ok || len(pr.data) != 0 {
		return nil
	}
	return secret
}

@(private = "file")
SOME_AK :: "04c4a1b2a3d1f0e9d8c4a1b2a3d1f0e9d8c4a1b2a3d1f0e9d8c4a1b2a3d1f0e9d81122334455667788112233445566778811223344556677881122334455667788"

@(private = "file")
some_ak_name :: proc() -> []u8 {
	point := make([]u8, AK_SIZE, context.temp_allocator)
	assert(from_hex(SOME_AK, point))
	return ak_name(point, context.temp_allocator)
}

@(test)
the_ak_is_described_as_lacd_makes_it :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// What tpm.create_key asks the TPM for: a restricted ECDSA P-256 signing
	// key whose secret part the TPM made and keeps.
	testing.expect_value(t, to_hex(ak_public(nil)), "0023000b00050072000000100018000b000300100000" + "0000")
	name := some_ak_name()
	testing.expect_value(t, len(name), 34)
	testing.expect_value(t, name[0], 0x00)
	testing.expect_value(t, name[1], 0x0b)
}

@(test)
cfb_is_its_own_inverse :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key := make([]u8, 16)
	crypto.rand_bytes(key)
	for size in ([]int{0, 1, 15, 16, 17, 34, 64}) {
		data := make([]u8, size)
		crypto.rand_bytes(data)
		encrypted := aes_cfb(key, data)
		testing.expect(t, size == 0 || string(encrypted) != string(data))
		testing.expect(t, string(aes_cfb(key, encrypted, true)) == string(data))
	}
}

@(test)
an_rsa_ek_gives_back_the_secret :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	key: rsa.Private_Key
	testing.expect(t, rsa.private_key_generate(&key, 2048))
	n := make([]u8, 256)
	testing.expect_value(t, rsa.private_key_n(&key, n), 256)
	ek := ek_area("L-1", n)

	secret := make([]u8, CREDENTIAL_SECRET_SIZE)
	crypto.rand_bytes(secret)
	name := some_ak_name()
	challenge, problem := make_credential(ek, name, secret)
	testing.expect_value(t, problem, "")
	c, ok := parse_challenge(challenge)
	testing.expect(t, ok)
	testing.expect_value(t, c.nv_index, EK_NV_L1)
	testing.expect_value(t, len(c.encrypted_seed), 2 + 256)
	testing.expect(t, string(activate(challenge, name, &key, nil)) == string(secret))

	// For another key, the TPM refuses.
	other := make([]u8, len(name))
	copy(other, name)
	other[len(other) - 1] ~= 1
	testing.expect(t, activate(challenge, other, &key, nil) == nil)
	// So it does if the credential was changed.
	challenge[10] ~= 1
	testing.expect(t, activate(challenge, name, &key, nil) == nil)
}

@(test)
ecc_eks_give_back_the_secret :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	for template in ([]string{"L-2", "H-3"}) {
		curve: ecdh.Curve = .SECP384R1 if template == "H-3" else .SECP256R1
		key: ecdh.Private_Key
		testing.expect(t, ecdh.private_key_generate(&key, curve))
		point := make([]u8, 97 if template == "H-3" else 65)
		ecdh.private_key_public_bytes(&key, point)
		ek := ek_area(template, point)

		secret := make([]u8, CREDENTIAL_SECRET_SIZE)
		crypto.rand_bytes(secret)
		name := some_ak_name()
		challenge, problem := make_credential(ek, name, secret)
		testing.expect_value(t, problem, "")
		c, _ := parse_challenge(challenge)
		testing.expect_value(t, c.nv_index, EK_NV_H3 if template == "H-3" else EK_NV_L2)
		testing.expect(t, string(activate(challenge, name, nil, &key)) == string(secret))

		// Another EK cannot.
		stranger: ecdh.Private_Key
		testing.expect(t, ecdh.private_key_generate(&stranger, curve))
		testing.expect(t, activate(challenge, name, nil, &stranger) == nil)
	}
}

@(test)
what_is_not_an_ek_lac_makes_gets_no_challenge :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	secret := make([]u8, CREDENTIAL_SECRET_SIZE)
	_, problem := make_credential(transmute([]u8)string("nonsense"), some_ak_name(), secret)
	testing.expect_value(t, problem, "malformed endorsement key")
	// The AK is not an EK: it is a signing key.
	point := make([]u8, AK_SIZE)
	testing.expect(t, from_hex(SOME_AK, point))
	_, problem = make_credential(ak_public(point), some_ak_name(), secret)
	testing.expect_value(t, problem, "not an endorsement key lac makes")

	_, ok := parse_challenge({0, 0, 0, 1, 0, 2, 0})
	testing.expect(t, !ok)
}

// lacd's reply names neither key, so a receiver that kept only the answer
// learns from the answer which AK and EK its challenge was made for: an
// answer made for one EK is not taken for another sent with the same AK.
@(test)
an_answer_says_which_ak_and_ek_it_was_made_for :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	ak := make([]u8, AK_SIZE)
	testing.expect(t, from_hex(SOME_AK, ak))
	n := make([]u8, 256)
	crypto.rand_bytes(n)
	ek := ek_area("L-1", n)

	answer := challenge_secret(ak, ek)
	testing.expect_value(t, len(answer), CREDENTIAL_SECRET_SIZE)
	testing.expect(t, answer_is_for(answer, ak, ek))
	testing.expect(t, string(challenge_secret(ak, ek)) != string(answer))

	other_ek := make([]u8, len(ek))
	copy(other_ek, ek)
	other_ek[len(other_ek) - 1] ~= 1
	testing.expect(t, !answer_is_for(answer, ak, other_ek))
	other_ak := make([]u8, len(ak))
	copy(other_ak, ak)
	other_ak[len(other_ak) - 1] ~= 1
	testing.expect(t, !answer_is_for(answer, other_ak, ek))

	// Nor is an answer that was changed, cut short, or made at random.
	changed := make([]u8, len(answer))
	copy(changed, answer)
	changed[0] ~= 1
	testing.expect(t, !answer_is_for(changed, ak, ek))
	testing.expect(t, !answer_is_for(answer[:CREDENTIAL_SECRET_SIZE - 1], ak, ek))
	random := make([]u8, CREDENTIAL_SECRET_SIZE)
	crypto.rand_bytes(random)
	testing.expect(t, !answer_is_for(random, ak, ek))
}
