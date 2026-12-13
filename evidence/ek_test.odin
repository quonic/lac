// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:bytes"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/asn1"
import "core:encoding/hex"
import "core:fmt"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"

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
@(private)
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
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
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
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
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
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")
	// What it found is still said, so that the missing issuer can be named.
	testing.expect_value(t, check.issuer, "CN=swtpm-localca")
	testing.expect_value(t, check.model, "swtpm")

	// The TPM may carry the rest of the chain itself.
	issuer := SWTPM_ISSUER
	chain_store: Trust_Store
	trust_store_add_file(&chain_store, issuer)
	check = check_ek(keys, chain_store_der(&chain_store), {}, &store, context.temp_allocator)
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
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "key does not match")

	// One bit of the modulus changed.
	public := public_for(rsa)
	changed := make([]u8, len(public), context.temp_allocator)
	copy(changed, public)
	changed[len(changed) - 1] ~= 1
	keys = []Ek{{template = "L-1", public = changed, certificate = rsa}}
	check = check_ek(keys, nil, {}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "key does not match")
}

@(test)
what_cannot_be_read_fails :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa := SWTPM_EK_RSA
	garbage := transmute([]u8)string("not a certificate")
	check := check_ek([]Ek{{template = "L-1", public = public_for(rsa), certificate = garbage}}, nil, {}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "certificate not readable")

	// A certificate cut short.
	check = check_ek([]Ek{{template = "L-1", public = public_for(rsa), certificate = rsa[:len(rsa) - 1]}}, nil, {}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "certificate not readable")

	check = check_ek(nil, nil, {}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "no endorsement key")
	check = check_ek([]Ek{{template = "L-1", public = public_for(rsa)}}, nil, {}, &store, context.temp_allocator)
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
	check := check_ek(keys, nil, {receiver = ecc}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.template, "H-3")
}

@(test)
a_certificate_the_machine_supplies_is_checked_like_the_tpms :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa, ecc := SWTPM_EK_RSA, SWTPM_EK_ECC
	keys := []Ek {
		{template = "L-1", public = public_for(rsa)},
		{template = "H-3", public = public_for(ecc)},
	}
	// Matched to whichever key it is for, in whatever order.
	check := check_ek(keys, nil, {supplied = {ecc, rsa}}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.certificate_from, "supplied")
	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `"certificate_from":"supplied",`))

	// The TPM's own is checked first.
	held := []Ek{{template = "L-1", public = public_for(rsa), certificate = rsa}, keys[1]}
	check = check_ek(held, nil, {supplied = {ecc}}, &store, context.temp_allocator)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.certificate_from, "tpm")
	testing.expect_value(t, check.template, "L-1")

	// One for another TPM's key counts for nothing.
	check = check_ek(keys[:1], nil, {supplied = {ecc}}, &store, context.temp_allocator)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "key does not match")

	// The receiver's, if given, is the only one tried.
	check = check_ek(keys[:1], nil, {supplied = {rsa}, receiver = ecc}, &store, context.temp_allocator)
	testing.expect_value(t, check.problem, "key does not match")
	testing.expect_value(t, check.certificate_from, "receiver")
}

@(test)
chain_certificates_from_elsewhere_are_links_and_never_roots :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root, issuer, rsa := SWTPM_ROOT, SWTPM_ISSUER, SWTPM_EK_RSA
	issuer_store, root_store: Trust_Store
	trust_store_add_file(&issuer_store, issuer)
	trust_store_add_file(&root_store, root)
	issuer_der := chain_store_der(&issuer_store)
	root_der := chain_store_der(&root_store)
	keys := []Ek{{template = "L-1", public = public_for(rsa)}}

	// Only the root is known; the machine supplies the issuer, or the
	// receiver fetched it.
	check := check_ek(keys, nil, {supplied = {rsa}, supplied_chain = issuer_der}, &root_store, context.temp_allocator)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "name")
	check = check_ek(keys, nil, {receiver = rsa, receiver_chain = issuer_der}, &root_store, context.temp_allocator)
	testing.expect(t, check.verified)

	// A root among them is not trusted.
	empty: Trust_Store
	both := [][]u8{root_der[0], issuer_der[0]}
	check = check_ek(keys, nil, {supplied = {rsa}, supplied_chain = both}, &empty, context.temp_allocator)
	testing.expect_value(t, check.problem, "unknown issuer")
	check = check_ek(keys, nil, {receiver = rsa, receiver_chain = both}, &empty, context.temp_allocator)
	testing.expect_value(t, check.problem, "unknown issuer")
}

// Only a certificate the TPM holds may be the EK certificate's issuer by key
// identifier; one the machine keeps elsewhere is found by name or not at all.
@(test)
a_supplied_chain_certificate_is_not_matched_by_key_identifier :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store: Trust_Store
	trust_store_add(&store, PLUTON[.Root], true)
	trust_store_add(&store, PLUTON[.ICA], false)
	ek := PLUTON[.EK]
	keys := []Ek{{template = "L-1", nv_index = 0x01c00002, public = public_for(ek), certificate = ek}}
	supplied := [][]u8{PLUTON[.SVN07], PLUTON[.Device_CA]}
	check := check_ek(keys, nil, {supplied_chain = supplied}, &store, context.temp_allocator, PLUTON_NOW)
	testing.expect_value(t, check.problem, "unknown issuer")
	check = check_ek(keys, supplied, {}, &store, context.temp_allocator, PLUTON_NOW)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "key_id")
}

// AMD names its RSA and its ECC authority alike ("PRG-RN"). Where only the
// one of the wrong kind is there, the issuer is unknown: its key did not
// sign the certificate, which is not a signature lac cannot check.
@(test)
an_issuer_named_alike_with_a_key_of_another_kind_is_not_the_issuer :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	rsa, issuer := SWTPM_EK_RSA, SWTPM_ISSUER
	issuer_store: Trust_Store
	trust_store_add_file(&issuer_store, issuer)
	ecc_authority, _ := x509.parse(PLUTON[.Device_CA])
	testing.expect_value(t, check_signature(issuer_store.intermediates[0], &ecc_authority, false), x509.Error.Signature_Invalid)
	leaf, _ := x509.parse(rsa)
	testing.expect_value(t, check_signature(&leaf, &ecc_authority, true), x509.Error.Signature_Invalid)
	testing.expect_value(t, check_signature(&leaf, issuer_store.intermediates[0], false), x509.Error.None)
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
	write_ek_check(&b, check_ek(keys, nil, {}, &store, context.temp_allocator))
	verdict := strings.to_string(b)
	testing.expect(t, strings.has_prefix(verdict, `"ek":{"verified":true,"template":"L-1","certificate":"x509:`))
	testing.expect(t, strings.contains(verdict, `"certificate_from":"tpm","manufacturer":"id:00001014","model":"swtpm","version":"id:20240125"`))
	testing.expect(t, !strings.contains(verdict, `"problem"`))
	testing.expect(t, !strings.contains(verdict, `"roots_as_of"`))

	// The caller says how old the bundled roots are.
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
	check.roots_as_of = "2026-11-17"
	strings.builder_reset(&b)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `"root":"CN=swtpm-localca-rootca","roots_as_of":"2026-11-17",`))
	testing.expect(t, !strings.contains(strings.to_string(b), `"certificates_given"`))

	// And which lists of the certificates sent apart it was given, if any.
	check.certificates_given = bit_set[Certificate_List]{.Chain, .Supplied}
	strings.builder_reset(&b)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `"roots_as_of":"2026-11-17","certificates_given":["chain","supplied"],`))
	check.certificates_given = bit_set[Certificate_List]{}
	strings.builder_reset(&b)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `"certificates_given":[],`))
}

// Chains with SHA-1 and P-521 signatures, from testdata/chains/generate.
@(private = "file")
Chain_File :: enum {
	RSA_Root,
	P521_Root,
	SHA1_CA,
	P521_CA,
	EK_Below_SHA1_CA,
	EK_Signed_SHA1,
	EK_Below_P521_CA,
	EK_Signed_P521,
	SHA1_Not_CA,
	EK_Below_Not_CA,
	SHA1_No_Keycertsign,
	EK_Below_No_Keycertsign,
	SHA1_Critical,
	EK_Below_Critical,
	SHA1_Name_Constraints,
	EK_Below_Name_Constraints,
	SHA1_Expired,
	EK_Below_Expired,
	SHA1_Pathlen0,
	SHA1_Below_Pathlen0,
	EK_Below_Pathlen0,
}

@(private = "file")
CHAINS := [Chain_File][]u8 {
	.RSA_Root                  = #load("testdata/chains/rsa-root.der"),
	.P521_Root                 = #load("testdata/chains/p521-root.der"),
	.SHA1_CA                   = #load("testdata/chains/sha1-ca.der"),
	.P521_CA                   = #load("testdata/chains/p521-ca.der"),
	.EK_Below_SHA1_CA          = #load("testdata/chains/ek-below-sha1-ca.der"),
	.EK_Signed_SHA1            = #load("testdata/chains/ek-signed-sha1.der"),
	.EK_Below_P521_CA          = #load("testdata/chains/ek-below-p521-ca.der"),
	.EK_Signed_P521            = #load("testdata/chains/ek-signed-p521.der"),
	.SHA1_Not_CA               = #load("testdata/chains/sha1-not-ca.der"),
	.EK_Below_Not_CA           = #load("testdata/chains/ek-below-not-ca.der"),
	.SHA1_No_Keycertsign       = #load("testdata/chains/sha1-no-keycertsign.der"),
	.EK_Below_No_Keycertsign   = #load("testdata/chains/ek-below-no-keycertsign.der"),
	.SHA1_Critical             = #load("testdata/chains/sha1-critical.der"),
	.EK_Below_Critical         = #load("testdata/chains/ek-below-critical.der"),
	.SHA1_Name_Constraints     = #load("testdata/chains/sha1-name-constraints.der"),
	.EK_Below_Name_Constraints = #load("testdata/chains/ek-below-name-constraints.der"),
	.SHA1_Expired              = #load("testdata/chains/sha1-expired.der"),
	.EK_Below_Expired          = #load("testdata/chains/ek-below-expired.der"),
	.SHA1_Pathlen0             = #load("testdata/chains/sha1-pathlen0.der"),
	.SHA1_Below_Pathlen0       = #load("testdata/chains/sha1-below-pathlen0.der"),
	.EK_Below_Pathlen0         = #load("testdata/chains/ek-below-pathlen0.der"),
}

// A store of the given roots and intermediates; a nil entry is skipped.
@(private = "file")
chain_store :: proc(roots: []Chain_File, intermediates: [][]u8) -> (store: Trust_Store) {
	for root in roots {
		trust_store_add(&store, CHAINS[root], true)
	}
	for intermediate in intermediates {
		trust_store_add(&store, intermediate, false)
	}
	assert(store.unreadable == 0)
	return
}

@(private = "file")
check_chain_ek :: proc(ek: Chain_File, store: ^Trust_Store) -> Ek_Check {
	certificate := CHAINS[ek]
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	return check_ek(keys, nil, {}, store, context.temp_allocator)
}

// The signature of a certificate with its last byte changed.
@(private = "file")
tampered :: proc(der: []u8) -> []u8 {
	copy := slice.clone(der, context.temp_allocator)
	copy[len(copy) - 1] ~= 0x01
	return copy
}

@(test)
an_ek_below_a_sha1_authority_verifies_and_says_so :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := chain_store({.RSA_Root}, {CHAINS[.SHA1_CA]})
	check := check_chain_ek(.EK_Below_SHA1_CA, &store)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.weak, "sha1")
	testing.expect_value(t, check.root, "CN=LAC test rsa-root")

	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `"root":"CN=LAC test rsa-root","weak":"sha1"`))

	// An EK certificate that is itself signed with SHA-1.
	store = chain_store({.RSA_Root}, nil)
	check = check_chain_ek(.EK_Signed_SHA1, &store)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.weak, "sha1")
}

@(test)
an_ek_below_a_p521_authority_verifies :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := chain_store({.P521_Root}, {CHAINS[.P521_CA]})
	check := check_chain_ek(.EK_Below_P521_CA, &store)
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.weak, "")
	testing.expect_value(t, check.root, "CN=LAC test p521-root")

	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check)
	testing.expect(t, !strings.contains(strings.to_string(b), `"weak"`))

	// An EK certificate signed by the P-521 key itself.
	store = chain_store({.P521_Root}, nil)
	check = check_chain_ek(.EK_Signed_P521, &store)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.weak, "")
}

@(test)
a_bad_sha1_or_p521_signature_does_not_verify :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := chain_store({.RSA_Root}, {tampered(CHAINS[.SHA1_CA])})
	check := check_chain_ek(.EK_Below_SHA1_CA, &store)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")

	store = chain_store({.P521_Root}, {tampered(CHAINS[.P521_CA])})
	check = check_chain_ek(.EK_Below_P521_CA, &store)
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")

	// The right names, the wrong keys: each root in the other's place
	// cannot have signed, whatever the algorithm.
	store = chain_store({.P521_Root}, nil)
	check = check_chain_ek(.EK_Signed_SHA1, &store)
	testing.expect(t, !check.verified)
}

// The rules LAC's own walk keeps, which x509.verify_chain keeps for the
// chains it can check. Each of these authorities signs with SHA-1, so only
// the walk could get past it; each breaks one rule.
@(test)
the_chain_walk_keeps_the_path_rules :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		ek:            Chain_File,
		intermediates: []Chain_File,
		verifies:      bool,
	}
	cases := []Case {
		{.EK_Below_SHA1_CA, {.SHA1_CA}, true},
		{.EK_Below_Not_CA, {.SHA1_Not_CA}, false},
		{.EK_Below_No_Keycertsign, {.SHA1_No_Keycertsign}, false},
		{.EK_Below_Critical, {.SHA1_Critical}, false},
		{.EK_Below_Name_Constraints, {.SHA1_Name_Constraints}, false},
		{.EK_Below_Expired, {.SHA1_Expired}, false},
		{.EK_Below_Pathlen0, {.SHA1_Pathlen0, .SHA1_Below_Pathlen0}, false},
		// Without the authority between, nothing chains.
		{.EK_Below_SHA1_CA, {}, false},
	}
	for c in cases {
		intermediates := make([dynamic][]u8, context.temp_allocator)
		for i in c.intermediates {
			append(&intermediates, CHAINS[i])
		}
		store := chain_store({.RSA_Root}, intermediates[:])
		leaf, err := x509.parse(CHAINS[c.ek], context.temp_allocator)
		testing.expect_value(t, err, x509.Error.None)

		chain, walk_err := walk_chain(&leaf, store.roots[:], store.intermediates[:], leaf.not_before, true, context.temp_allocator)
		testing.expectf(t, (walk_err == .None) == c.verifies, "%v: %v", c.ek, walk_err)
		if c.verifies {
			testing.expect_value(t, len(chain), 3)
		}
		check := check_chain_ek(c.ek, &store)
		testing.expectf(t, check.verified == c.verifies, "%v: %v", c.ek, check.problem)
	}

	// The walk without SHA-1 says it saw a signature it cannot check.
	store := chain_store({.RSA_Root}, {CHAINS[.SHA1_CA]})
	leaf, _ := x509.parse(CHAINS[.EK_Below_SHA1_CA], context.temp_allocator)
	_, err := walk_chain(&leaf, store.roots[:], store.intermediates[:], leaf.not_before, false, context.temp_allocator)
	testing.expect_value(t, err, x509.Error.Unsupported_Algorithm)
}

// A chain x509 can check is not walked again, and says nothing weak.
@(test)
a_chain_x509_checks_is_not_weak :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	certificate := SWTPM_EK_RSA
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.weak, "")
}

// A chain shaped like an AMD Pluton TPM's, from testdata/pluton/generate: an
// EK certificate that names its issuer "SVN04", the firmware authority the
// TPM holds, named "SVN07" but with the same key, and the device authority
// above it, both starting after the EK certificate; then an authority and a
// root. Variants break one rule each.
@(private)
Pluton_File :: enum {
	Root,
	ICA,
	ICA_Expired,
	Device_CA,
	Device_CA_Expired,
	Device_CA_Pathlen0,
	Device_CA_Name_Constraints,
	SVN07,
	SVN07_Not_CA,
	SVN07_Other_Key,
	SVN07_Renamed_Issuer,
	SVN04,
	EK,
	Root_Empty,
	ICA_Empty,
	Device_CA_Empty,
	Device_CA_Revokes_SVN07,
	SVN04_Empty,
	SVN04_Revokes_EK,
	SVN07_Empty,
	SVN07_Revokes_EK,
}

@(private)
PLUTON := [Pluton_File][]u8 {
	.Root                      = #load("testdata/pluton/root.der"),
	.ICA                       = #load("testdata/pluton/ica.der"),
	.ICA_Expired               = #load("testdata/pluton/ica-expired.der"),
	.Device_CA                 = #load("testdata/pluton/device-ca.der"),
	.Device_CA_Expired         = #load("testdata/pluton/device-ca-expired.der"),
	.Device_CA_Pathlen0        = #load("testdata/pluton/device-ca-pathlen0.der"),
	.Device_CA_Name_Constraints= #load("testdata/pluton/device-ca-name-constraints.der"),
	.SVN07                     = #load("testdata/pluton/svn07.der"),
	.SVN07_Not_CA              = #load("testdata/pluton/svn07-not-ca.der"),
	.SVN07_Other_Key           = #load("testdata/pluton/svn07-other-key.der"),
	.SVN07_Renamed_Issuer      = #load("testdata/pluton/svn07-renamed-issuer.der"),
	.SVN04                     = #load("testdata/pluton/svn04.der"),
	.EK                        = #load("testdata/pluton/ek.der"),
	.Root_Empty                = #load("testdata/pluton/root-empty.crl"),
	.ICA_Empty                 = #load("testdata/pluton/ica-empty.crl"),
	.Device_CA_Empty           = #load("testdata/pluton/device-ca-empty.crl"),
	.Device_CA_Revokes_SVN07   = #load("testdata/pluton/device-ca-revokes-svn07.crl"),
	.SVN04_Empty               = #load("testdata/pluton/svn04-empty.crl"),
	.SVN04_Revokes_EK          = #load("testdata/pluton/svn04-revokes-ek.crl"),
	.SVN07_Empty               = #load("testdata/pluton/svn07-empty.crl"),
	.SVN07_Revokes_EK          = #load("testdata/pluton/svn07-revokes-ek.crl"),
}

// May 2026: after every authority of the chain has started, and before the
// expired variants' end.
@(private)
PLUTON_NOW :: time.Time{1_780_000_000 * 1e9}

// Checks the Pluton EK certificate with the root and `bundled` in the store,
// and `held` as the certificates the TPM holds. With `fetched`, the EK
// certificate is given as one the receiver fetched rather than the TPM's.
// Certificates in `broken` have their signature changed.
@(private)
check_pluton :: proc(
	bundled: []Pluton_File,
	held: []Pluton_File,
	crls: []Pluton_File = nil,
	fetched := false,
	now := PLUTON_NOW,
	broken: bit_set[Pluton_File] = {},
) -> Ek_Check {
	file :: proc(f: Pluton_File, broken: bit_set[Pluton_File]) -> []u8 {
		return tampered(PLUTON[f]) if f in broken else PLUTON[f]
	}
	store: Trust_Store
	trust_store_add(&store, PLUTON[.Root], true)
	for f in bundled {
		trust_store_add(&store, file(f, broken), false)
	}
	for f in crls {
		ok := trust_store_add_crls(&store, PLUTON[f])
		assert(ok)
	}
	chain := make([dynamic][]u8, context.temp_allocator)
	for f in held {
		append(&chain, file(f, broken))
	}
	ek := PLUTON[.EK]
	keys := []Ek{{template = "L-1", nv_index = 0x01c00002, public = public_for(ek), certificate = nil if fetched else ek}}
	return check_ek(keys, chain[:], {receiver = ek if fetched else nil}, &store, context.temp_allocator, now)
}

@(test)
a_pluton_ek_certificate_chains_by_key_identifier :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	check := check_pluton({.ICA}, {.SVN07, .Device_CA})
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "key_id")
	testing.expect_value(t, check.issuer, "O=LAC test,OU=FIRMWARE EKICA TEST0000,CN=LAC test PLUTON Firmware SVN04")
	testing.expect_value(t, check.root, "O=LAC test,CN=LAC test Pluton root")
	testing.expect_value(t, check.weak, "")
	testing.expect_value(t, check.revocation, "unknown")

	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `SVN04","issuer_matched_by":"key_id","root":"O=LAC test,CN=LAC test Pluton root",`))

	// In any order, and with the EK certificate fetched rather than held.
	testing.expect_value(t, check_pluton({.ICA}, {.Device_CA, .SVN07}).issuer_matched_by, "key_id")
	check = check_pluton({.ICA}, {.SVN07, .Device_CA}, fetched = true)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "key_id")

	// Without the certificates the TPM holds, nothing chains.
	check = check_pluton({.ICA}, nil)
	testing.expect_value(t, check.problem, "unknown issuer")
	testing.expect_value(t, check.issuer_matched_by, "")
	check = check_pluton({.ICA}, {.SVN07})
	testing.expect_value(t, check.problem, "unknown issuer")
}

@(test)
an_issuer_found_by_name_says_so :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	certificate := SWTPM_EK_RSA
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	check := check_ek(keys, nil, {}, &store, context.temp_allocator)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "name")
	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check)
	testing.expect(t, strings.contains(strings.to_string(b), `"issuer":"CN=swtpm-localca","issuer_matched_by":"name","root":`))

	// The firmware authority under the name the EK certificate gives: by
	// name, though the authority above it starts after the EK certificate.
	check = check_pluton({.ICA}, {.SVN04, .SVN07, .Device_CA})
	testing.expect_value(t, check.problem, "")
	testing.expect_value(t, check.issuer_matched_by, "name")

	// Where a certificate has the name, the key identifier is not tried,
	// even if that certificate cannot have issued the EK certificate.
	check = check_pluton({.ICA}, {.SVN04, .SVN07, .Device_CA}, broken = {.SVN04})
	testing.expect_value(t, check.problem, "unknown issuer")
	// Nor if it is not valid when it would need to be.
	check = check_pluton({.ICA, .SVN04}, {.SVN07, .Device_CA}, now = time.Time{1_600_000_000 * 1e9})
	testing.expect_value(t, check.problem, "unknown issuer")
}

@(test)
a_key_identifier_is_matched_only_with_a_key_that_signed :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// The name and key identifier of the firmware authority, another key.
	check := check_pluton({.ICA}, {.SVN07_Other_Key, .Device_CA})
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")
	// The right key in a certificate that is not an authority's.
	check = check_pluton({.ICA}, {.SVN07_Not_CA, .Device_CA})
	testing.expect_value(t, check.problem, "unknown issuer")
	// The one with the key that signed is found among them.
	check = check_pluton({.ICA}, {.SVN07_Other_Key, .SVN07, .Device_CA})
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "key_id")
}

@(test)
only_a_certificate_the_tpm_holds_is_matched_by_key_identifier :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// The firmware authority among the bundled ones, or added by the
	// receiver, which go to the same store.
	check := check_pluton({.ICA, .SVN07}, {.Device_CA})
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")
	check = check_pluton({.ICA, .SVN07, .Device_CA}, nil)
	testing.expect_value(t, check.problem, "unknown issuer")
	check = check_pluton({.ICA, .SVN07, .Device_CA}, nil, fetched = true)
	testing.expect_value(t, check.problem, "unknown issuer")
	// Held by the TPM, the rest of the chain may be bundled.
	check = check_pluton({.ICA, .Device_CA}, {.SVN07})
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "key_id")
}

@(test)
above_the_ek_certificate_issuers_are_matched_by_name :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// The firmware authority names an issuer no certificate has, though the
	// device authority's key signed it and its key identifier says so.
	check := check_pluton({.ICA}, {.SVN07_Renamed_Issuer, .Device_CA})
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")

	// The firmware authority counts for the path length of those above it:
	// the device authority allows none below it.
	check = check_pluton({.ICA}, {.SVN07, .Device_CA_Pathlen0})
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")

	// Name constraints above are not checked against the EK certificate
	// here, so such a chain is refused, as LAC's own chain walk refuses it.
	check = check_pluton({.ICA}, {.SVN07, .Device_CA_Name_Constraints})
	testing.expect_value(t, check.problem, "unknown issuer")
}

@(test)
an_authority_must_be_valid_when_the_ek_certificate_was_issued_or_now :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// Valid from after the EK certificate's start until before now.
	check := check_pluton({.ICA}, {.SVN07, .Device_CA_Expired})
	testing.expect(t, !check.verified)
	testing.expect_value(t, check.problem, "unknown issuer")

	// Valid when the EK certificate was issued, expired now; the others valid
	// only now.
	check = check_pluton({.ICA_Expired}, {.SVN07, .Device_CA})
	testing.expect_value(t, check.problem, "")
	testing.expect(t, check.verified)
	testing.expect_value(t, check.issuer_matched_by, "key_id")

	// Before the device authority started, it is valid at neither.
	check = check_pluton({.ICA}, {.SVN07, .Device_CA}, now = time.Time{1_735_689_600 * 1e9}) // 2025-01-01
	testing.expect_value(t, check.problem, "unknown issuer")
	// And the root too must be valid then or now.
	check = check_pluton({.ICA}, {.SVN07, .Device_CA}, now = time.Time{2_524_608_000 * 1e9}) // 2050-01-01
	testing.expect_value(t, check.problem, "unknown issuer")
}

// The orders of the P-384 and P-521 curves, from SEC 2 version 2.
@(private = "file")
P384_ORDER :: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
@(private = "file")
P521_ORDER :: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"

// The certificate `der`, signed with ECDSA on a curve of order `order`
// (hex), with the signature's s replaced by order - s. That is another
// signature of the same certificate by the same key, which anyone holding
// the certificate can make without the key.
@(private = "file")
negated_s :: proc(der: []u8, order: string) -> []u8 {
	outer: asn1.Cursor
	asn1.cursor_init(&outer, der)
	certificate, err := asn1.read_sequence(&outer)
	assert(err == .None)
	start := certificate.pos
	_, _, err = asn1.read_any(&certificate) // tbsCertificate
	assert(err == .None)
	tbs := certificate.data[start:certificate.pos]
	start = certificate.pos
	_, _, err = asn1.read_any(&certificate) // signatureAlgorithm
	assert(err == .None)
	algorithm := certificate.data[start:certificate.pos]
	octets: []u8
	octets, err = asn1.read_bit_string_octets(&certificate)
	assert(err == .None)
	inner: asn1.Cursor
	asn1.cursor_init(&inner, octets)
	signature, _ := asn1.read_sequence(&inner)
	r, _ := asn1.read_unsigned_integer_bytes(&signature)
	s, _ := asn1.read_unsigned_integer_bytes(&signature)

	n, decode_err := hex.decode(transmute([]u8)string(order), context.temp_allocator)
	assert(decode_err == nil && len(s) <= len(n))
	negated := make([]u8, len(n), context.temp_allocator)
	borrow := 0
	for i := len(n) - 1; i >= 0; i -= 1 {
		at := i - (len(n) - len(s))
		difference := int(n[i]) - (int(s[at]) if at >= 0 else 0) - borrow
		borrow = 1 if difference < 0 else 0
		negated[i] = u8(difference + 256 * borrow)
	}
	assert(borrow == 0)
	twin, merr := asn1.marshal(
		asn1.sequence(
			{
				asn1.raw(tbs),
				asn1.raw(algorithm),
				asn1.bit_string_wrap({asn1.sequence({asn1.integer_unsigned(r), asn1.integer_unsigned(negated)})}),
			},
		),
		context.temp_allocator,
	)
	assert(merr == .None)
	return twin
}

// The name openssl would make for the key a certificate is for: the
// SHA-256 of its SubjectPublicKeyInfo.
@(private = "file")
spki_name_of :: proc(der: []u8) -> string {
	certificate, err := x509.parse(der, context.temp_allocator)
	assert(err == .None)
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, certificate.raw_spki, digest[:])
	return strings.concatenate({"spki:", to_hex(digest[:])}, context.temp_allocator)
}

// Whoever has an EK certificate signed with ECDSA can make another that
// verifies as well, by replacing s in its signature with n - s. The
// certificate's name changes; the EK's does not.
@(test)
an_ecdsa_signed_ek_certificate_and_its_twin_name_the_same_ek :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		ek:            Chain_File,
		intermediates: [][]u8,
		order:         string,
	}
	cases := []Case {
		// Signed on P-384, which core:crypto/x509 checks.
		{.EK_Below_P521_CA, {CHAINS[.P521_CA]}, P384_ORDER},
		// Signed on P-521, which evidence/chain.odin checks.
		{.EK_Signed_P521, nil, P521_ORDER},
	}
	for c in cases {
		store := chain_store({.P521_Root}, c.intermediates)
		original := CHAINS[c.ek]
		twin := negated_s(original, c.order)
		testing.expect(t, !bytes.equal(original, twin))

		checks: [2]Ek_Check
		for certificate, i in ([][]u8{original, twin}) {
			keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
			checks[i] = check_ek(keys, nil, {}, &store, context.temp_allocator)
			testing.expectf(t, checks[i].verified, "%v (%d): %s", c.ek, i, checks[i].problem)
		}
		testing.expect(t, checks[0].certificate != checks[1].certificate)
		testing.expect_value(t, checks[0].id, checks[1].id)
		testing.expect_value(t, checks[0].id, spki_name_of(original))
	}
}

// An EK's name is the same whatever certificate came with it, and from
// wherever, and with none; it is made from the key alone, as openssl makes
// it from a certificate, and each of a TPM's EKs has its own.
@(test)
an_ek_is_named_by_its_key :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := swtpm_store()
	rsa, ecc := SWTPM_EK_RSA, SWTPM_EK_ECC
	rsa_public, ecc_public := public_for(rsa), public_for(ecc)
	testing.expect_value(t, ek_id(rsa_public), spki_name_of(rsa))
	testing.expect_value(t, ek_id(ecc_public), spki_name_of(ecc))
	testing.expect(t, ek_id(rsa_public) != ek_id(ecc_public))

	from_tpm := check_ek({{template = "L-1", public = rsa_public, certificate = rsa}}, nil, {}, &store)
	supplied := check_ek({{template = "L-1", public = rsa_public}}, nil, {supplied = {rsa}}, &store)
	none := check_ek({{template = "L-1", public = rsa_public}}, nil, {}, &store)
	testing.expect(t, from_tpm.verified && supplied.verified)
	testing.expect_value(t, from_tpm.certificate_from, "tpm")
	testing.expect_value(t, supplied.certificate_from, "supplied")
	testing.expect_value(t, none.problem, "no certificate")
	testing.expect_value(t, supplied.id, from_tpm.id)
	testing.expect_value(t, none.id, from_tpm.id)

	// What the public area says besides the key is not checked against the
	// certificate, and does not change the name.
	changed := slice.clone(rsa_public)
	changed[10] ~= 0xff // in the policy digest
	other_policy := check_ek({{template = "L-1", public = changed, certificate = rsa}}, nil, {}, &store)
	testing.expect(t, other_policy.verified)
	testing.expect_value(t, other_policy.id, from_tpm.id)

	b := strings.builder_make()
	write_ek_check(&b, from_tpm)
	testing.expect(t, strings.has_suffix(strings.to_string(b), fmt.tprintf(`,"id":"%s"}}`, from_tpm.id)))

	testing.expect_value(t, ek_id(rsa_public[:len(rsa_public) - 1]), "")
}

// A public area for an RSA key, as a TPM would give it, with the parts that
// can be written more than one way for the same key given.
@(private = "file")
rsa_public_area :: proc(bits: u16, exponent: u32, n: []u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	put_be(&b, TPM_ALG_RSA, 2)
	put_be(&b, u64(TPM_ALG_SHA256), 2)
	put_be(&b, 0x000300b2, 4)
	put_be(&b, 0, 2)
	put_be(&b, TPM_ALG_NULL, 2)
	put_be(&b, TPM_ALG_NULL, 2)
	put_be(&b, u64(bits), 2)
	put_be(&b, u64(exponent), 4)
	put_be(&b, u64(len(n)), 2)
	append(&b, ..n)
	return b[:]
}

@(private = "file")
p384_public_area :: proc(x, y: []u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	put_be(&b, TPM_ALG_ECC, 2)
	put_be(&b, 0x000c, 2)
	put_be(&b, 0x000300f2, 4)
	put_be(&b, 0, 2)
	put_be(&b, TPM_ALG_NULL, 2)
	put_be(&b, TPM_ALG_NULL, 2)
	put_be(&b, TPM_ECC_NIST_P384, 2)
	put_be(&b, TPM_ALG_NULL, 2)
	put_be(&b, u64(len(x)), 2)
	append(&b, ..x)
	put_be(&b, u64(len(y)), 2)
	append(&b, ..y)
	return b[:]
}

// One key written in the ways a public area allows has one name: the
// exponent as 0 (the default, 65537) or written out, the modulus with
// leading zeros, any key size, an ECC coordinate shorter than the curve's
// size or padded to it. A coordinate longer than that is no key of the
// curve, and has no name.
@(test)
an_ek_s_name_does_not_depend_on_how_its_key_is_written :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	rsa_certificate, rsa_err := x509.parse(SWTPM_EK_RSA, context.temp_allocator)
	assert(rsa_err == .None)
	n := rsa_certificate.rsa_n
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	padded_n := make([]u8, len(n) + 2)
	copy(padded_n[2:], n)
	rsa_name := spki_name_of(SWTPM_EK_RSA)
	for public in ([][]u8 {
			rsa_public_area(2048, 0, n),
			rsa_public_area(2048, 65537, n),
			rsa_public_area(2048, 0, padded_n),
			rsa_public_area(1024, 0, n),
		}) {
		testing.expect_value(t, ek_id(public), rsa_name)
	}
	testing.expect(t, ek_id(rsa_public_area(2048, 3, n)) != rsa_name)

	// A coordinate whose first byte is zero, as a TPM may give it in 47
	// bytes. The name is made from the bytes, not from a point on the curve.
	ecc_certificate, ecc_err := x509.parse(SWTPM_EK_ECC, context.temp_allocator)
	assert(ecc_err == .None)
	x := slice.clone(ecc_certificate.ec_point[1:49])
	y := ecc_certificate.ec_point[49:97]
	x[0] = 0
	short := ek_id(p384_public_area(x[1:], y))
	testing.expect(t, short != "")
	testing.expect_value(t, ek_id(p384_public_area(x, y)), short)
	testing.expect(t, short != spki_name_of(SWTPM_EK_ECC))
	testing.expect_value(t, ek_id(p384_public_area(ecc_certificate.ec_point[1:49], y)), spki_name_of(SWTPM_EK_ECC))

	too_long := make([]u8, 49)
	copy(too_long[1:], x)
	testing.expect_value(t, ek_id(p384_public_area(too_long, y)), "")
}
