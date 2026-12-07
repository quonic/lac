// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:crypto/x509"
import "core:strings"
import "core:testing"

// EK certificates a software TPM (swtpm) was given by a throwaway local
// authority, which is all the root and the issuer are.
@(private = "file")
SWTPM_ROOT :: #load("testdata/swtpm/root.pem")
@(private = "file")
SWTPM_ISSUER :: #load("testdata/swtpm/issuer.pem")
@(private = "file")
SWTPM_EK_RSA :: #load("testdata/swtpm/ek-rsa2048.der")
@(private = "file")
SWTPM_EK_ECC :: #load("testdata/swtpm/ek-secp384r1.der")

@(private = "file")
swtpm_store :: proc() -> (store: Trust_Store) {
	root, issuer := SWTPM_ROOT, SWTPM_ISSUER
	trust_store_add_file(&store, root)
	trust_store_add_file(&store, issuer)
	return
}

@(private = "file")
put_be :: proc(b: ^[dynamic]u8, value: u64, size: int) {
	for i := size - 1; i >= 0; i -= 1 {
		append(b, u8(value >> (8 * uint(i))))
	}
}

// The public area a TPM would give for the key in `der`, as an EK of the
// template its kind of key has.
@(private = "file")
public_for :: proc(der: []u8) -> []u8 {
	certificate, err := x509.parse(der, context.temp_allocator)
	assert(err == .None)
	b := make([dynamic]u8, context.temp_allocator)
	#partial switch certificate.public_key_algorithm {
	case .RSA:
		put_be(&b, TPM_ALG_RSA, 2)
		put_be(&b, u64(TPM_ALG_SHA256), 2)
		put_be(&b, 0x000300b2, 4)
		put_be(&b, 32, 2)
		append(&b, ..make([]u8, 32, context.temp_allocator))
		put_be(&b, 0x0006, 2)
		put_be(&b, 128, 2)
		put_be(&b, 0x0043, 2)
		put_be(&b, TPM_ALG_NULL, 2)
		put_be(&b, 2048, 2)
		put_be(&b, 0, 4)
		n := certificate.rsa_n
		for len(n) > 0 && n[0] == 0 {
			n = n[1:]
		}
		put_be(&b, u64(len(n)), 2)
		append(&b, ..n)
	case .ECDSA_P384:
		put_be(&b, TPM_ALG_ECC, 2)
		put_be(&b, 0x000c, 2)
		put_be(&b, 0x000300f2, 4)
		put_be(&b, 48, 2)
		append(&b, ..make([]u8, 48, context.temp_allocator))
		put_be(&b, 0x0006, 2)
		put_be(&b, 256, 2)
		put_be(&b, 0x0043, 2)
		put_be(&b, TPM_ALG_NULL, 2)
		put_be(&b, TPM_ECC_NIST_P384, 2)
		put_be(&b, TPM_ALG_NULL, 2)
		put_be(&b, 48, 2)
		append(&b, ..certificate.ec_point[1:49])
		put_be(&b, 48, 2)
		append(&b, ..certificate.ec_point[49:97])
	case:
		panic("not a kind of key these tests know")
	}
	return b[:]
}

@(test)
an_rsa_ek_certificate_verifies :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	certificate := SWTPM_EK_RSA
	keys := []Ek{{template = "L-1", nv_index = 0x01c00002, public = public_for(certificate), certificate = certificate}}
	check := check_ek(keys, nil, nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.template, "L-1")
	testing.expect_value(t, check.manufacturer, "id:00001014")
	testing.expect_value(t, check.model, "swtpm")
	testing.expect_value(t, check.root, "CN=swtpm-localca-rootca")
	testing.expect_value(t, check.issuer, "CN=swtpm-localca")
	testing.expect_value(t, check.certificate, certificate_name(certificate, context.temp_allocator))
}

@(test)
an_ecc_ek_certificate_verifies :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa, ecc := SWTPM_EK_RSA, SWTPM_EK_ECC
	// No certificate for the RSA key; the ECC one is checked.
	keys := []Ek {
		{template = "L-1", nv_index = 0x01c00002, public = public_for(rsa)},
		{template = "H-3", nv_index = 0x01c00016, public = public_for(ecc), certificate = ecc},
	}
	check := check_ek(keys, nil, nil, &store, context.temp_allocator)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.template, "H-3")
}

@(test)
an_unknown_issuer_is_not_verified :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// Only the root: the issuer between it and the EK is missing.
	store: Trust_Store
	root := SWTPM_ROOT
	trust_store_add_file(&store, root)
	certificate := SWTPM_EK_RSA
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	check := check_ek(keys, nil, nil, &store, context.temp_allocator)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")
	// What it found is still said, so that the missing issuer can be named.
	testing.expect_value(t, check.issuer, "CN=swtpm-localca")
	testing.expect_value(t, check.model, "swtpm")

	// The TPM may carry the rest of the chain itself.
	issuer := SWTPM_ISSUER
	chain_store: Trust_Store
	trust_store_add_file(&chain_store, issuer)
	check = check_ek(keys, chain_store_der(&chain_store), nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
}

@(private = "file")
chain_store_der :: proc(store: ^Trust_Store) -> [][]u8 {
	list := make([dynamic][]u8, context.temp_allocator)
	for certificate in store.roots {
		append(&list, certificate.raw)
	}
	for certificate in store.intermediates {
		append(&list, certificate.raw)
	}
	return list[:]
}

@(test)
a_certificate_for_another_key_does_not_match :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa, ecc := SWTPM_EK_RSA, SWTPM_EK_ECC
	keys := []Ek{{template = "L-1", public = public_for(rsa), certificate = ecc}}
	check := check_ek(keys, nil, nil, &store, context.temp_allocator)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "key does not match")

	// One bit of the modulus changed.
	public := public_for(rsa)
	changed := make([]u8, len(public), context.temp_allocator)
	copy(changed, public)
	changed[len(changed) - 1] ~= 1
	keys = []Ek{{template = "L-1", public = changed, certificate = rsa}}
	check = check_ek(keys, nil, nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "key does not match")
}

@(test)
what_cannot_be_read_fails :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa := SWTPM_EK_RSA
	garbage := transmute([]u8)string("not a certificate")
	check := check_ek([]Ek{{template = "L-1", public = public_for(rsa), certificate = garbage}}, nil, nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "certificate not readable")

	// A certificate cut short.
	check = check_ek([]Ek{{template = "L-1", public = public_for(rsa), certificate = rsa[:len(rsa) - 1]}}, nil, nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "certificate not readable")

	check = check_ek(nil, nil, nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "no endorsement key")
	check = check_ek([]Ek{{template = "L-1", public = public_for(rsa)}}, nil, nil, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "no certificate")
	testing.expect(t, check.public != "")
}

@(test)
a_certificate_fetched_elsewhere_is_matched_to_its_key :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa, ecc := SWTPM_EK_RSA, SWTPM_EK_ECC
	keys := []Ek {
		{template = "L-1", public = public_for(rsa)},
		{template = "H-3", public = public_for(ecc)},
	}
	check := check_ek(keys, nil, ecc, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.template, "H-3")
}

@(test)
certificates_one_after_another_are_split :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	rsa, ecc := SWTPM_EK_RSA, SWTPM_EK_ECC
	data := make([dynamic]u8, context.temp_allocator)
	append(&data, ..rsa)
	append(&data, ..ecc)
	append(&data, 0xff, 0xff, 0xff) // padding
	parts := split_certificates(data[:], context.temp_allocator)
	testing.expect_value(t, len(parts), 2)
	if len(parts) == 2 {
		testing.expect(t, string(parts[0]) == string(rsa))
		testing.expect(t, string(parts[1]) == string(ecc))
	}
	testing.expect_value(t, len(split_certificates(rsa[:len(rsa) - 1], context.temp_allocator)), 0)
}

@(test)
the_ek_check_is_written_for_a_verdict :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	certificate := SWTPM_EK_RSA
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check_ek(keys, nil, nil, &store, context.temp_allocator))
	verdict := strings.to_string(b)
	testing.expect(t, strings.has_prefix(verdict, `"ek":{"verified":true,"template":"L-1","certificate":"x509:`))
	testing.expect(t, strings.contains(verdict, `"manufacturer":"id:00001014","model":"swtpm","version":"id:20240125"`))
	testing.expect(t, !strings.contains(verdict, `"problem"`))
}
