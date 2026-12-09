// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"

// From testdata/crls/generate.
@(private = "file")
File :: enum {
	RSA_Root,
	P521_Root,
	CRL_CA,
	No_CRLSign_CA,
	EK_Signed_RSA,
	EK_Below_CRL_CA,
	EK_Below_No_CRLSign_CA,
	EK_Signed_P521,
	Root_Empty,
	Root_Empty_PEM,
	Root_Revokes_EK,
	Root_Revokes_CA,
	Root_Expired,
	Root_Expired_Revokes_EK,
	Root_Critical,
	Root_SHA1_Empty,
	Root_SHA1_Revokes_EK,
	CA_Empty,
	CA_Revokes_EK,
	CA_Revokes_Serial_30,
	No_CRLSign_CA_Empty,
	No_CRLSign_CA_Revokes_Serial_32,
	P521_Root_Empty,
	P521_Root_Revokes_EK,
	Expired_CA,
	EK_Below_Expired_CA,
	Expired_CA_Empty,
	Root_Critical_Revokes_EK,
	Root_No_Next,
}

@(private = "file")
FILES := [File][]u8 {
	.RSA_Root                = #load("testdata/crls/rsa-root.der"),
	.P521_Root               = #load("testdata/crls/p521-root.der"),
	.CRL_CA                  = #load("testdata/crls/crl-ca.der"),
	.No_CRLSign_CA           = #load("testdata/crls/no-crlsign-ca.der"),
	.EK_Signed_RSA           = #load("testdata/crls/ek-signed-rsa.der"),
	.EK_Below_CRL_CA         = #load("testdata/crls/ek-below-crl-ca.der"),
	.EK_Below_No_CRLSign_CA  = #load("testdata/crls/ek-below-no-crlsign-ca.der"),
	.EK_Signed_P521          = #load("testdata/crls/ek-signed-p521.der"),
	.Root_Empty              = #load("testdata/crls/root-empty.crl"),
	.Root_Empty_PEM          = #load("testdata/crls/root-empty.crl.pem"),
	.Root_Revokes_EK         = #load("testdata/crls/root-revokes-ek.crl"),
	.Root_Revokes_CA         = #load("testdata/crls/root-revokes-ca.crl"),
	.Root_Expired            = #load("testdata/crls/root-expired.crl"),
	.Root_Expired_Revokes_EK = #load("testdata/crls/root-expired-revokes-ek.crl"),
	.Root_Critical           = #load("testdata/crls/root-critical.crl"),
	.Root_SHA1_Empty         = #load("testdata/crls/root-sha1-empty.crl"),
	.Root_SHA1_Revokes_EK    = #load("testdata/crls/root-sha1-revokes-ek.crl"),
	.CA_Empty                = #load("testdata/crls/ca-empty.crl"),
	.CA_Revokes_EK           = #load("testdata/crls/ca-revokes-ek.crl"),
	.CA_Revokes_Serial_30    = #load("testdata/crls/ca-revokes-serial-30.crl"),
	.No_CRLSign_CA_Empty     = #load("testdata/crls/no-crlsign-ca-empty.crl"),
	.No_CRLSign_CA_Revokes_Serial_32 = #load("testdata/crls/no-crlsign-ca-revokes-serial-32.crl"),
	.P521_Root_Empty         = #load("testdata/crls/p521-root-empty.crl"),
	.P521_Root_Revokes_EK    = #load("testdata/crls/p521-root-revokes-ek.crl"),
	.Expired_CA              = #load("testdata/crls/expired-ca.der"),
	.EK_Below_Expired_CA     = #load("testdata/crls/ek-below-expired-ca.der"),
	.Expired_CA_Empty        = #load("testdata/crls/expired-ca-empty.crl"),
	.Root_Critical_Revokes_EK = #load("testdata/crls/root-critical-revokes-ek.crl"),
	.Root_No_Next            = #load("testdata/crls/root-no-next.crl"),
}

// The CRLs are current from June 2025 to 2049; the expired ones were until
// 2021.
@(private = "file")
NOW :: time.Time{1_780_000_000 * 1e9} // May 2026

@(private = "file")
Case :: struct {
	ek:            File,
	authorities:   []File,
	crls:          []File,
	verified:      bool,
	revocation:    string,
	weak:          string,
}

@(private = "file")
run :: proc(t: ^testing.T, c: Case, now := NOW, loc := #caller_location) -> Ek_Check {
	store: Trust_Store
	for authority, i in c.authorities {
		trust_store_add(&store, FILES[authority], i == 0)
	}
	for crl in c.crls {
		testing.expect(t, trust_store_add_crls(&store, FILES[crl]), loc = loc)
	}
	certificate := FILES[c.ek]
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	check := check_ek(keys, nil, nil, &store, context.temp_allocator, now)
	testing.expectf(t, check.verified == c.verified, "%v %v: verified %v, %q", c.ek, c.crls, check.verified, check.problem, loc = loc)
	testing.expectf(t, check.revocation == c.revocation, "%v %v: revocation %q", c.ek, c.crls, check.revocation, loc = loc)
	testing.expectf(t, check.weak == c.weak, "%v %v: weak %q", c.ek, c.crls, check.weak, loc = loc)
	if c.revocation == "revoked" {
		testing.expect_value(t, check.problem, "revoked", loc = loc)
	} else {
		testing.expect_value(t, check.problem, "", loc = loc)
	}
	return check
}

@(test)
a_revoked_ek_certificate_is_not_verified :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := []File{.RSA_Root}
	run(t, {.EK_Signed_RSA, root, nil, true, "unknown", ""})
	run(t, {.EK_Signed_RSA, root, {.Root_Empty}, true, "good", ""})
	run(t, {.EK_Signed_RSA, root, {.Root_Empty_PEM}, true, "good", ""})
	check := run(t, {.EK_Signed_RSA, root, {.Root_Revokes_EK}, false, "revoked", ""})
	// One list that revokes it is enough, whatever the others say.
	run(t, {.EK_Signed_RSA, root, {.Root_Empty, .Root_Revokes_EK}, false, "revoked", ""})

	b := strings.builder_make(context.temp_allocator)
	write_ek_check(&b, check)
	verdict := strings.to_string(b)
	testing.expect(t, strings.has_prefix(verdict, `"ek":{"verified":false,"problem":"revoked",`))
	testing.expect(t, strings.contains(verdict, `"root":"CN=LAC test rsa-root","revocation":"revoked"`))
}

@(test)
an_ek_certificate_below_a_revoked_authority_is_not_verified :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	chain := []File{.RSA_Root, .CRL_CA}
	// The authority between has to be covered as well.
	run(t, {.EK_Below_CRL_CA, chain, {.Root_Empty}, true, "unknown", ""})
	run(t, {.EK_Below_CRL_CA, chain, {.CA_Empty}, true, "unknown", ""})
	run(t, {.EK_Below_CRL_CA, chain, {.Root_Empty, .CA_Empty}, true, "good", ""})
	run(t, {.EK_Below_CRL_CA, chain, {.Root_Revokes_CA, .CA_Empty}, false, "revoked", ""})
	run(t, {.EK_Below_CRL_CA, chain, {.Root_Revokes_CA}, false, "revoked", ""})
	run(t, {.EK_Below_CRL_CA, chain, {.Root_Empty, .CA_Revokes_EK}, false, "revoked", ""})
}

@(test)
a_missing_or_expired_crl_is_unknown :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := []File{.RSA_Root}
	run(t, {.EK_Signed_RSA, root, {.Root_Expired}, true, "unknown", ""})
	// Not yet current, and no longer.
	run(t, {.EK_Signed_RSA, root, {.Root_Empty}, true, "unknown", ""}, time.Time{1_735_689_600 * 1e9}) // 2025-01-01
	run(t, {.EK_Signed_RSA, root, {.Root_Empty}, true, "unknown", ""}, time.Time{2_524_608_000 * 1e9}) // 2050-01-01
	// A revocation in an old list still counts.
	run(t, {.EK_Signed_RSA, root, {.Root_Expired_Revokes_EK}, false, "revoked", ""})
	// A list that plans no next one is not known to be current.
	run(t, {.EK_Signed_RSA, root, {.Root_No_Next}, true, "unknown", ""})
}

@(test)
a_certificate_expired_now_is_never_good :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	// The authority expired in 2022; its EK certificate is from 2021, so the
	// chain verifies, and current lists that leave the authority out say
	// nothing about it: authorities drop expired certificates from their lists.
	chain := []File{.RSA_Root, .Expired_CA}
	run(t, {.EK_Below_Expired_CA, chain, {.Root_Empty, .Expired_CA_Empty}, true, "unknown", ""})
}

@(test)
a_crl_that_cannot_be_trusted_is_ignored :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := []File{.RSA_Root}

	// A bad signature.
	store: Trust_Store
	trust_store_add(&store, FILES[.RSA_Root], true)
	bad := slice.clone(FILES[.Root_Revokes_EK], context.temp_allocator)
	bad[len(bad) - 1] ~= 0x01
	testing.expect(t, trust_store_add_crls(&store, bad))
	certificate := FILES[.EK_Signed_RSA]
	keys := []Ek{{template = "L-1", public = public_for(certificate), certificate = certificate}}
	check := check_ek(keys, nil, nil, &store, context.temp_allocator, NOW)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.revocation, "unknown")

	// A critical extension that is not understood.
	run(t, {.EK_Signed_RSA, root, {.Root_Critical}, true, "unknown", ""})
	// Such a list that names the certificate keeps another list from saying
	// "good", though it does not revoke it (a delta CRL may list a
	// certificate to take it off).
	run(t, {.EK_Signed_RSA, root, {.Root_Empty, .Root_Critical_Revokes_EK}, true, "unknown", ""})
	run(t, {.EK_Signed_RSA, root, {.Root_Empty, .Root_Critical}, true, "good", ""})
	// Another authority listing the same serial number.
	run(t, {.EK_Signed_RSA, {.RSA_Root, .CRL_CA}, {.Root_Empty, .CA_Revokes_Serial_30}, true, "good", ""})
	// A list in another authority's name, signed with the issuer's key.
	run(t, {.EK_Below_CRL_CA, {.RSA_Root, .CRL_CA}, {.Root_Empty, .CA_Empty, .No_CRLSign_CA_Revokes_Serial_32}, true, "good", ""})
	// An authority that may not sign CRLs.
	run(t, {.EK_Below_No_CRLSign_CA, {.RSA_Root, .No_CRLSign_CA}, {.Root_Empty, .No_CRLSign_CA_Empty}, true, "unknown", ""})
	// The P-521 root's list for an RSA root's certificate.
	run(t, {.EK_Signed_RSA, root, {.P521_Root_Empty}, true, "unknown", ""})
}

@(test)
crls_signed_with_sha1_or_on_p521_are_checked :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := []File{.RSA_Root}
	run(t, {.EK_Signed_RSA, root, {.Root_SHA1_Empty}, true, "good", "sha1"})
	run(t, {.EK_Signed_RSA, root, {.Root_SHA1_Revokes_EK}, false, "revoked", "sha1"})
	run(t, {.EK_Signed_P521, {.P521_Root}, {.P521_Root_Empty}, true, "good", ""})
	run(t, {.EK_Signed_P521, {.P521_Root}, {.P521_Root_Revokes_EK}, false, "revoked", ""})
}

@(test)
crls_are_read :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	crl, ok := parse_crl(FILES[.Root_Revokes_EK])
	testing.expect(t, ok)
	testing.expect_value(t, len(crl.revoked), 1)
	testing.expect(t, !crl.unhandled_critical)
	testing.expect(t, crl.next_update != {})

	critical, critical_ok := parse_crl(FILES[.Root_Critical])
	testing.expect(t, critical_ok && critical.unhandled_critical)

	// Two one after another, and things that are not CRLs.
	store: Trust_Store
	both := make([dynamic]u8, context.temp_allocator)
	append(&both, ..FILES[.Root_Empty])
	append(&both, ..FILES[.CA_Empty])
	testing.expect(t, trust_store_add_crls(&store, both[:]))
	testing.expect_value(t, len(store.crls), 2)
	testing.expect(t, !trust_store_add_crls(&store, FILES[.RSA_Root]))
	testing.expect(t, !trust_store_add_crls(&store, transmute([]u8)string("not a CRL")))
	testing.expect(t, !trust_store_add_crls(&store, FILES[.Root_Empty][:len(FILES[.Root_Empty]) - 1]))
	pem_certificate := transmute([]u8)string("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	testing.expect(t, !trust_store_add_crls(&store, pem_certificate))
}

// A chain whose first link was found by key identifier (see ek_test.odin) is
// looked up as it was verified: the firmware authority the TPM holds is
// among its certificates, and a CRL for the EK certificate is one in the
// name the EK certificate gives its issuer, signed with that authority's key.
@(test)
a_chain_matched_by_key_identifier_is_looked_up_as_verified :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		crls:       []Pluton_File,
		verified:   bool,
		revocation: string,
	}
	cases := []Case {
		{{.Root_Empty, .ICA_Empty, .Device_CA_Empty, .SVN04_Empty}, true, "good"},
		// The firmware authority the TPM holds, revoked by the device one.
		{{.Root_Empty, .ICA_Empty, .Device_CA_Revokes_SVN07, .SVN04_Empty}, false, "revoked"},
		{{.Root_Empty, .ICA_Empty, .Device_CA_Empty, .SVN04_Revokes_EK}, false, "revoked"},
		// Nothing from the device authority: the firmware one is not covered.
		{{.Root_Empty, .ICA_Empty, .SVN04_Empty}, true, "unknown"},
		// A list in the firmware authority's later name does not cover what
		// was issued in the earlier one.
		{{.Root_Empty, .ICA_Empty, .Device_CA_Empty, .SVN07_Empty}, true, "unknown"},
		{{.Root_Empty, .ICA_Empty, .Device_CA_Empty, .SVN04_Empty, .SVN07_Revokes_EK}, true, "good"},
	}
	for c in cases {
		check := check_pluton({.ICA}, {.SVN07, .Device_CA}, c.crls, now = NOW)
		testing.expectf(t, check.verified == c.verified, "%v: verified %v, %q", c.crls, check.verified, check.problem)
		testing.expectf(t, check.revocation == c.revocation, "%v: revocation %q", c.crls, check.revocation)
		testing.expectf(t, check.issuer_matched_by == "key_id", "%v: matched by %q", c.crls, check.issuer_matched_by)
	}

	// An authority valid when the EK certificate was issued, expired now: the
	// chain verifies, and is never "good".
	crls := []Pluton_File{.Root_Empty, .ICA_Empty, .Device_CA_Empty, .SVN04_Empty}
	check := check_pluton({.ICA_Expired}, {.SVN07, .Device_CA}, crls, now = NOW)
	testing.expect(t, check.verified)
	testing.expect_value(t, check.revocation, "unknown")
}

// A DER element of `tag` holding `parts` one after another.
@(private = "file")
tlv :: proc(tag: u8, parts: ..[]u8) -> []u8 {
	content := make([dynamic]u8, context.temp_allocator)
	for part in parts {
		append(&content, ..part)
	}
	out := make([dynamic]u8, context.temp_allocator)
	append(&out, tag)
	switch n := len(content); {
	case n < 0x80:
		append(&out, u8(n))
	case n <= 0xff:
		append(&out, 0x81, u8(n))
	case:
		append(&out, 0x82, u8(n >> 8), u8(n))
	}
	append(&out, ..content[:])
	return out[:]
}

// A CRL revoking one serial number, given as the INTEGER's content. Its
// signature is not a signature; parse_crl does not check it.
@(private = "file")
crl_revoking :: proc(serial: []u8) -> []u8 {
	SEQUENCE :: 0x30
	algorithm := tlv(SEQUENCE, tlv(0x06, {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}), tlv(0x05))
	issuer := tlv(SEQUENCE, tlv(0x31, tlv(SEQUENCE, tlv(0x06, {0x55, 0x04, 0x03}), tlv(0x0c, transmute([]u8)string("Root")))))
	date := tlv(0x17, transmute([]u8)string("250601000000Z"))
	entry := tlv(SEQUENCE, tlv(0x02, serial), date)
	tbs := tlv(SEQUENCE, tlv(0x02, {0x01}), algorithm, issuer, date, tlv(SEQUENCE, entry))
	return tlv(SEQUENCE, tbs, algorithm, tlv(0x03, {0x00, 0x00}))
}

// revocation_status compares serial numbers byte for byte, which is only
// right because both are read as DER, where an INTEGER has one encoding: a
// CRL that writes one with a needless leading zero is refused, not read as
// a serial that matches nothing.
@(test)
a_crl_with_a_serial_not_in_its_shortest_form_is_refused :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	crl, ok := parse_crl(crl_revoking({0x30}))
	testing.expect(t, ok)
	testing.expect_value(t, len(crl.revoked), 1)
	testing.expect(t, ok && slice.equal(crl.revoked[0], []u8{0x30}))
	// A leading zero is needed before a byte with its top bit set.
	_, ok = parse_crl(crl_revoking({0x00, 0x80}))
	testing.expect(t, ok)

	padded := crl_revoking({0x00, 0x30})
	_, ok = parse_crl(padded)
	testing.expect(t, !ok)
	store: Trust_Store
	testing.expect(t, !trust_store_add_crls(&store, padded))
	testing.expect_value(t, len(store.crls), 0)
}
