// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:encoding/base64"
import "core:strings"
import "core:testing"

@(private = "file")
EK_RSA :: #load("testdata/swtpm/ek-rsa2048.der")
@(private = "file")
EK_ECC :: #load("testdata/swtpm/ek-secp384r1.der")
@(private = "file")
ISSUER_PEM :: #load("testdata/swtpm/issuer.pem")
@(private = "file")
AIA :: #load("testdata/aia/aia.der")

// The expected addresses were worked out apart from lac, with Python's
// hashlib, base64 and urllib.parse.quote, by the rules tpm2-tools follows.
@(test)
the_makers_addresses_are_made_from_the_key :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	rsa, ecc := EK_RSA, EK_ECC
	amd, intel, ok := ek_certificate_urls(public_for(rsa))
	testing.expect(t, ok)
	testing.expect_value(t, amd, "https://ftpm.amd.com/pki/aia/332aabba393a1aa4b6a8da161f1dfba4")
	testing.expect_value(t, intel, "https://ekop.intel.com/ekcertservice/MO7q-LN8rM5LfWQxbWXgs9afMWWBY0y6AUe3eYPOh24%3D")

	amd, intel, ok = ek_certificate_urls(public_for(ecc))
	testing.expect(t, ok)
	testing.expect_value(t, amd, "https://ftpm.amd.com/pki/aia/77f26c54537ca503b9605b9d56413a2f")
	testing.expect_value(t, intel, "https://ekop.intel.com/ekcertservice/xhF9J26v98ZN1xrCtAbP9hrQKrqzOyY8F_B0XUZAsak%3D")

	b := strings.builder_make()
	write_ek_urls(&b, amd, intel)
	testing.expect_value(t, strings.to_string(b), strings.concatenate({`{"amd":"`, amd, `","intel":"`, intel, `"}`}))

	_, _, ok = ek_certificate_urls({1, 2, 3})
	testing.expect(t, !ok)
}

@(test)
a_certificate_is_read_from_what_an_address_answers :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	rsa, issuer_pem := EK_RSA, ISSUER_PEM
	testing.expect(t, string(certificate_from_response(rsa)) == string(rsa))
	issuer := certificate_from_response(issuer_pem)
	testing.expect(t, issuer != nil && issuer[0] == 0x30)

	// Intel's answer, with its padding escaped, left on or taken off.
	encoded := base64.encode(rsa, base64.ENC_URL_TABLE)
	for certificate in ([]string{encoded, strings.trim_right(encoded, "="), strings.concatenate({strings.trim_right(encoded, "="), "%3D"})}) {
		response := strings.concatenate({`{"pubhash":"abc","certificate":"`, certificate, `"}`})
		testing.expect(t, string(certificate_from_response(transmute([]u8)response)) == string(rsa))
	}

	// DER is taken as it is, even where its last byte looks like white
	// space.
	ends_in_newline := make([dynamic]u8)
	append(&ends_in_newline, ..rsa)
	ends_in_newline[len(ends_in_newline) - 1] = '\n'
	testing.expect(t, string(certificate_from_response(ends_in_newline[:])) == string(ends_in_newline[:]))

	// Nothing else.
	testing.expect(t, certificate_from_response(nil) == nil)
	testing.expect(t, certificate_from_response(transmute([]u8)string("<html>Not Found</html>")) == nil)
	testing.expect(t, certificate_from_response(rsa[:len(rsa) - 1]) == nil)
	two := make([dynamic]u8)
	append(&two, ..rsa)
	append(&two, ..rsa)
	testing.expect(t, certificate_from_response(two[:]) == nil)
	testing.expect(t, certificate_from_response(transmute([]u8)string(`{"certificate":"!!"}`)) == nil)
}

@(test)
where_an_issuers_certificate_is_is_read :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	aia, rsa := AIA, EK_RSA
	urls := ca_issuers(aia)
	testing.expect_value(t, len(urls), 2)
	if len(urls) == 2 {
		testing.expect_value(t, urls[0], "http://pki.example.test/issuer.crt")
		testing.expect_value(t, urls[1], "https://pki.example.test/aia/ABCDEF0123456789")
	}
	testing.expect_value(t, len(ca_issuers(rsa)), 0)
	testing.expect_value(t, len(ca_issuers({0x30, 0x00})), 0)
}
