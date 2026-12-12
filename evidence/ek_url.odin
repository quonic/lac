// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// Where an EK certificate can be had other than from the TPM. Firmware TPMs
// mostly hold none: AMD and Intel hand it out online, at an address made
// from a hash of the EK's public key, as tpm2-tools' tpm2_getekcertificate
// makes it. Certificates name where their issuer's certificate is in their
// "authority information access" extension ("CA Issuers").
//
// None of this is trusted: what is fetched counts only if it chains to a
// root the receiver chose (ek.odin). Fetching tells the maker, or whoever
// serves the address, which TPM is being asked about, and from where.

import "core:bytes"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/asn1"
import "core:encoding/base64"
import "core:encoding/json"
import "core:fmt"
import "core:strings"

EK_SERVER_AMD :: "https://ftpm.amd.com/pki/aia/"
EK_SERVER_INTEL :: "https://ekop.intel.com/ekcertservice/"

// The TCG's vendor IDs (TPM_PT_MANUFACTURER) of the makers above.
TPM_MANUFACTURER_AMD :: 0x414d4400 // "AMD\0"
TPM_MANUFACTURER_INTEL :: 0x494e5443 // "INTC"

// Where AMD and Intel would have the certificate for the EK whose public
// area (a TPMT_PUBLIC) is `public`; "" for a kind of key the maker's
// address cannot be made for. The receiver need not know which maker made
// the TPM: the other's address finds nothing.
//
// AMD: the first 16 bytes, in hex, of the SHA-256 of 00 00 22 22, the RSA
// exponent (4 bytes) and the modulus, or of 00 00 44 44 and the ECC point's
// x and y. Intel: the SHA-256 of the modulus and the exponent 01 00 01 (only
// the default exponent), or of x and y, in base64 with "-" for "+" and "_"
// for "/", its padding escaped for a URL.
ek_certificate_urls :: proc(public: []u8, allocator := context.allocator) -> (amd, intel: string, ok: bool) {
	p := parse_tpm_public(public) or_return
	context.allocator = allocator

	amd_hash, intel_hash: [32]u8
	amd_ctx, intel_ctx: hash.Context
	hash.init(&amd_ctx, .SHA256)
	hash.init(&intel_ctx, .SHA256)
	intel_ok := true
	switch p.type {
	case TPM_ALG_RSA:
		exponent := p.rsa_exponent if p.rsa_exponent != 0 else 0x00010001
		prefix := [8]u8{0, 0, 0x22, 0x22, u8(exponent >> 24), u8(exponent >> 16), u8(exponent >> 8), u8(exponent)}
		hash.update(&amd_ctx, prefix[:])
		hash.update(&amd_ctx, p.rsa_n)
		default_exponent := [3]u8{0x01, 0x00, 0x01}
		hash.update(&intel_ctx, p.rsa_n)
		hash.update(&intel_ctx, default_exponent[:])
		intel_ok = p.rsa_exponent == 0
	case TPM_ALG_ECC:
		prefix := [4]u8{0, 0, 0x44, 0x44}
		hash.update(&amd_ctx, prefix[:])
		hash.update(&amd_ctx, p.ecc_x)
		hash.update(&amd_ctx, p.ecc_y)
		hash.update(&intel_ctx, p.ecc_x)
		hash.update(&intel_ctx, p.ecc_y)
	}
	hash.final(&amd_ctx, amd_hash[:])
	hash.final(&intel_ctx, intel_hash[:])

	amd = strings.concatenate({EK_SERVER_AMD, to_hex(amd_hash[:16])})
	if intel_ok {
		encoded := base64.encode(intel_hash[:], allocator = context.temp_allocator)
		b := strings.builder_make()
		strings.write_string(&b, EK_SERVER_INTEL)
		for ch in transmute([]u8)encoded {
			switch ch {
			case '+':
				strings.write_byte(&b, '-')
			case '/':
				strings.write_byte(&b, '_')
			case '=':
				strings.write_string(&b, "%3D")
			case:
				strings.write_byte(&b, ch)
			}
		}
		intel = strings.to_string(b)
	}
	return amd, intel, true
}

// The certificate in what a maker's address, or a CA Issuers address,
// answered: DER, PEM, or Intel's JSON, {"pubhash":"…","certificate":"…"}
// with the certificate in base64url. nil if it is none of those.
certificate_from_response :: proc(response: []u8, allocator := context.allocator) -> []u8 {
	// DER as it is: its last byte can be one that looks like white space.
	if len(response) > 0 && response[0] == 0x30 {
		parts := split_certificates(response, allocator)
		if len(parts) == 1 && len(parts[0]) == len(response) {
			return parts[0]
		}
		return nil
	}
	data := bytes.trim_space(response)
	switch {
	case len(data) == 0:
		return nil
	case data[0] == '{':
		Intel_Response :: struct {
			certificate: string,
		}
		response: Intel_Response
		if json.unmarshal(data, &response, allocator = context.temp_allocator) != nil {
			return nil
		}
		// URL-safe, with or without padding, which may come escaped.
		text, _ := strings.replace_all(response.certificate, "%3D", "=", context.temp_allocator)
		text = strings.trim_right(text, "=")
		der, err := base64.decode(text, base64.DEC_URL_TABLE, allocator, {.No_Padding})
		if err != nil {
			return nil
		}
		return certificate_from_response(der, allocator)
	case:
		list := certificates_in_file(data, allocator)
		if len(list) == 1 {
			return list[0]
		}
	}
	return nil
}

// The addresses, http or https, where the certificate in `der` says its
// issuer's certificate is: the CA Issuers of its authority information
// access extension (RFC 5280, 4.2.2.1).
ca_issuers :: proc(der: []u8, allocator := context.allocator) -> []string {
	AUTHORITY_INFO_ACCESS :: [?]u8{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01}
	CA_ISSUERS :: [?]u8{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02}
	aia, ca_issuers_oid := AUTHORITY_INFO_ACCESS, CA_ISSUERS

	list := make([dynamic]string, allocator)
	certificate, err := x509.parse(der, context.temp_allocator)
	if err != .None {
		return list[:]
	}
	for extension in certificate.extensions {
		if !bytes.equal(extension.oid, aia[:]) {
			continue
		}
		outer: asn1.Cursor
		asn1.cursor_init(&outer, extension.value)
		descriptions, seq_err := asn1.read_sequence(&outer)
		if seq_err != .None {
			return list[:]
		}
		for !asn1.is_empty(&descriptions) {
			description, read_err := asn1.read_sequence(&descriptions)
			if read_err != .None {
				return list[:]
			}
			method, oid_err := asn1.read_oid(&description)
			if oid_err != .None || !bytes.equal(method, ca_issuers_oid[:]) {
				continue
			}
			// accessLocation: a GeneralName, of which only a
			// uniformResourceIdentifier [6] is of use.
			tag, location, any_err := asn1.read_any(&description)
			if any_err != .None || tag.class != .Context_Specific || tag.number != 6 {
				continue
			}
			url := string(location)
			if (strings.has_prefix(url, "http://") || strings.has_prefix(url, "https://")) && printable_url(url) {
				append(&list, strings.clone(url, allocator))
			}
		}
	}
	return list[:]
}

// Whether `url` holds only what may be passed on as it is, in JSON and to a
// program that fetches it.
@(private = "file")
printable_url :: proc(url: string) -> bool {
	for ch in transmute([]u8)url {
		if ch <= 0x20 || ch >= 0x7f || ch == '"' || ch == '\\' {
			return false
		}
	}
	return len(url) <= 2048
}

// Writes {"amd":"…","intel":"…"} for `ek_certificate_urls`, leaving out
// one there is none of.
write_ek_urls :: proc(b: ^strings.Builder, amd, intel: string) {
	strings.write_byte(b, '{')
	if amd != "" {
		fmt.sbprintf(b, `"amd":"%s"`, amd)
	}
	if intel != "" {
		fmt.sbprintf(b, `%s"intel":"%s"`, "," if amd != "" else "", intel)
	}
	strings.write_byte(b, '}')
}
