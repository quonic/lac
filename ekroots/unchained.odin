// SPDX-License-Identifier: AGPL-3.0-or-later
package ekroots

import "core:bytes"
import "core:crypto/x509"
import "core:strings"

import "../evidence"

// A bundled intermediate that does not chain to a bundled root, checked as
// of its own start of validity, as an EK certificate's chain is.
Unchained :: struct {
	// The SHA-256 of the certificate, in hex, as MANIFEST names it.
	sha256:  string,
	subject: string,
	// One word, hyphenated:
	//   issuer-not-bundled     no certificate has the name of its issuer
	//   issuer-name-encoded-differently
	//                          one has, but in other string types, which
	//                          names are not matched across
	//   issuer-starts-later    its issuers are valid only from after it
	//                          starts; an EK certificate issued later than
	//                          both may still chain
	//   and otherwise the problem an EK check would give, hyphenated.
	reason:  string,
}

// The bundled intermediates in `store` that do not chain, and why.
unchained :: proc(store: ^evidence.Trust_Store, allocator := context.allocator) -> []Unchained {
	context.allocator = allocator
	list := make([dynamic]Unchained)
	for intermediate in store.intermediates {
		_, _, err := evidence.verify_certificate_chain(
			intermediate,
			store.roots[:],
			store.intermediates[:],
			intermediate.not_before,
			context.temp_allocator,
		)
		if err == .None {
			continue
		}
		reason := strings.to_lower(evidence.chain_problem(err))
		if err == .Unknown_Authority {
			reason = unknown_authority_reason(store, intermediate)
		}
		append(
			&list,
			Unchained {
				sha256 = strings.trim_prefix(evidence.certificate_name(intermediate.raw), "x509:"),
				subject = name(intermediate.raw_subject),
				reason = strings.to_string(hyphenated(reason)),
			},
		)
	}
	return list[:]
}

@(private = "file")
unknown_authority_reason :: proc(store: ^evidence.Trust_Store, certificate: ^x509.Certificate) -> string {
	same_bytes, same_name, valid := false, false, false
	issuer := name(certificate.raw_issuer)
	for list in ([][dynamic]^x509.Certificate{store.roots, store.intermediates}) {
		for candidate in list {
			if candidate == certificate {
				continue
			}
			if bytes.equal(candidate.raw_subject, certificate.raw_issuer) {
				same_bytes = true
				valid ||= x509.valid_at(candidate, certificate.not_before)
			} else if name(candidate.raw_subject) == issuer {
				same_name = true
			}
		}
	}
	switch {
	case same_bytes && !valid:
		return "issuer starts later"
	case same_bytes:
		return "unknown issuer"
	case same_name:
		return "issuer name encoded differently"
	}
	return "issuer not bundled"
}

@(private = "file")
name :: proc(der: []u8) -> string {
	attributes, err := x509.parse_dn(der, context.temp_allocator)
	if err != .None {
		return "?"
	}
	return x509.dn_string(attributes)
}

@(private = "file")
hyphenated :: proc(text: string) -> strings.Builder {
	b := strings.builder_make()
	for ch in text {
		strings.write_rune(&b, '-' if ch == ' ' else ch)
	}
	return b
}
