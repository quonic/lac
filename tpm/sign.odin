// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

// A key that signs whatever it is given, unlike the AK, which signs only
// what the TPM itself produced. lacd does not use one: its reports are
// signed by a key in its memory. lac-hwcheck makes one to time how long the
// TPM takes to sign, which is what signing every report in the TPM would
// cost.

import "../evidence"

TPM_CC_SIGN :: 0x015d
TPM_ST_HASHCHECK :: 0x8024
TPMA_OBJECT_SIGN :: 1 << 18

// Has the TPM make an ECDSA P-256 signing key under the null hierarchy, which
// needs no password and forgets the key at the next reset. Returns its handle,
// still loaded, and its public point.
create_signing_key :: proc(t: ^Tpm) -> (handle: u32, point: [evidence.AK_SIZE]u8, ok: bool) {
	c := begin_command(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY)
	put(&c, TPM_RH_NULL, 4)
	put_empty_password(&c)
	put(&c, 4, 2) // the secret part: an empty password and no data
	put(&c, 0, 2)
	put(&c, 0, 2)

	public := make(Command, context.temp_allocator)
	put(&public, TPM_ALG_ECC, 2)
	put(&public, evidence.TPM_ALG_SHA256, 2)
	put(
		&public,
		TPMA_OBJECT_FIXED_TPM | TPMA_OBJECT_FIXED_PARENT | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN |
		TPMA_OBJECT_USER_WITH_AUTH | TPMA_OBJECT_SIGN,
		4,
	)
	put(&public, 0, 2) // no policy
	put(&public, TPM_ALG_NULL, 2) // no symmetric algorithm
	put(&public, TPM_ALG_ECDSA, 2)
	put(&public, evidence.TPM_ALG_SHA256, 2)
	put(&public, TPM_ECC_NIST_P256, 2)
	put(&public, TPM_ALG_NULL, 2) // no key derivation function
	put(&public, 0, 2) // the point: made by the TPM
	put(&public, 0, 2)
	put(&c, u64(len(public)), 2)
	append(&c, ..public[:])

	put(&c, 0, 2) // no outside information
	put(&c, 0, 4) // not tied to any registers

	r := transact(t, &c)
	handle = u32(take_number(&r, 4))
	take(&r, 4) // size of the parameters
	take(&r, 2) // size of the public part
	take(&r, 2 + 2 + 4) // type, name algorithm, attributes
	take_sized(&r) // policy
	take(&r, 2 + 2 + 2 + 2 + 2) // as asked for above
	x := take_sized(&r)
	y := take_sized(&r)
	if !r.ok || len(x) > COORDINATE_SIZE || len(y) > COORDINATE_SIZE {
		return 0, {}, false
	}
	point[0] = 0x04
	copy(point[1 + COORDINATE_SIZE - len(x):], x)
	copy(point[1 + 2 * COORDINATE_SIZE - len(y):], y)
	return handle, point, true
}

// Has the TPM sign a SHA-256 digest with a key made by create_signing_key.
sign :: proc(t: ^Tpm, handle: u32, digest: evidence.Digest) -> (signature: [evidence.QUOTE_SIGNATURE_SIZE]u8, ok: bool) {
	digest := digest
	c := begin_command(TPM_ST_SESSIONS, TPM_CC_SIGN)
	put(&c, u64(handle), 4)
	put_empty_password(&c)
	put(&c, len(digest), 2)
	append(&c, ..digest[:])
	put(&c, TPM_ALG_NULL, 2) // sign the way the key was made to
	// No ticket: a key that is not restricted needs none.
	put(&c, TPM_ST_HASHCHECK, 2)
	put(&c, TPM_RH_NULL, 4)
	put(&c, 0, 2)

	r := transact(t, &c)
	take(&r, 4) // size of the parameters
	algorithm := take_number(&r, 2)
	take(&r, 2) // hash
	sig_r := take_sized(&r)
	sig_s := take_sized(&r)
	if !r.ok || algorithm != TPM_ALG_ECDSA || len(sig_r) > COORDINATE_SIZE || len(sig_s) > COORDINATE_SIZE {
		return {}, false
	}
	copy(signature[COORDINATE_SIZE - len(sig_r):], sig_r)
	copy(signature[2 * COORDINATE_SIZE - len(sig_s):], sig_s)
	return signature, true
}
