// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// Certificate revocation lists (RFC 5280, section 5), with which a TPM maker
// withdraws an EK certificate or an authority below its root.
// core:crypto/x509 has no CRL reader and checks no revocation, so this
// reads them, and check_ek looks up every certificate of a verified chain
// but the root in the lists the receiver gave.
//
// A CRL counts only if it names the certificate's issuer, by the same bytes
// as the certificate does, and is signed by that issuer's own key, which, if
// it says what it may be used for, includes signing CRLs. Indirect CRLs,
// delta CRLs and CRLs restricted to part of what an authority issued carry
// critical extensions, and like any CRL with a critical extension this does
// not know, are not used.

import "core:bytes"
import "core:crypto/x509"
import "core:encoding/asn1"
import "core:encoding/pem"
import "core:time"

Crl :: struct {
	raw:                 []u8,
	// What its signature checks: the signed part, the signature and its
	// algorithm, laid out as a certificate's so that check_signature takes it.
	signed:              x509.Certificate,
	raw_issuer:          []u8,
	this_update:         time.Time,
	// Zero if the CRL does not say when the next one is due.
	next_update:         time.Time,
	// The serial numbers it revokes, as the INTEGERs' content.
	revoked:             [][]u8,
	// A critical extension, of the CRL or an entry, that is not understood.
	unhandled_critical:  bool,
}

// Reads a DER CertificateList. The data must outlive the CRL.
parse_crl :: proc(der: []u8, allocator := context.allocator) -> (crl: Crl, ok: bool) {
	outer_cursor: asn1.Cursor
	asn1.cursor_init(&outer_cursor, der)
	outer, err := asn1.read_sequence(&outer_cursor)
	if err != .None || asn1.done(&outer_cursor) != .None {
		return
	}
	crl.raw = der

	tbs_start := outer.pos
	tbs, tbs_err := asn1.read_sequence(&outer)
	if tbs_err != .None {
		return
	}
	crl.signed.raw_tbs = outer.data[tbs_start:outer.pos]
	algorithm, algorithm_ok := read_algorithm(&outer)
	signature, signature_err := asn1.read_bit_string_octets(&outer)
	if !algorithm_ok || signature_err != .None || asn1.done(&outer) != .None {
		return
	}
	crl.signed.signature_oid = algorithm
	crl.signed.signature_algorithm = signature_algorithm(algorithm)
	crl.signed.signature = signature

	// version INTEGER OPTIONAL: v2 (1) where there are extensions.
	if tag, peek_err := asn1.peek_tag(&tbs); peek_err == .None && tag == asn1.universal(.Integer) {
		version, version_err := asn1.read_integer_bytes(&tbs)
		if version_err != .None || len(version) != 1 || version[0] != 1 {
			return
		}
	}
	inner_algorithm, inner_ok := read_algorithm(&tbs)
	if !inner_ok || !bytes.equal(inner_algorithm, algorithm) {
		return
	}
	issuer_start := tbs.pos
	if _, issuer_err := asn1.read_sequence(&tbs); issuer_err != .None {
		return
	}
	crl.raw_issuer = tbs.data[issuer_start:tbs.pos]
	this_update, this_err := asn1.read_time(&tbs)
	if this_err != .None {
		return
	}
	crl.this_update = this_update
	if tag, peek_err := asn1.peek_tag(&tbs); peek_err == .None &&
	   (tag == asn1.universal(.UTC_Time) || tag == asn1.universal(.Generalized_Time)) {
		next_update, next_err := asn1.read_time(&tbs)
		if next_err != .None {
			return
		}
		crl.next_update = next_update
	}

	revoked := make([dynamic][]u8, allocator)
	if tag, peek_err := asn1.peek_tag(&tbs); peek_err == .None && tag == asn1.universal(.Sequence, true) {
		entries, entries_err := asn1.read_sequence(&tbs)
		if entries_err != .None {
			return
		}
		for !asn1.is_empty(&entries) {
			entry, entry_err := asn1.read_sequence(&entries)
			if entry_err != .None {
				return
			}
			serial, serial_err := asn1.read_integer_bytes(&entry)
			_, date_err := asn1.read_time(&entry)
			if serial_err != .None || date_err != .None {
				return
			}
			if !asn1.is_empty(&entry) {
				known, read_ok := read_extensions(&entry, ENTRY_EXTENSIONS[:])
				if !read_ok || asn1.done(&entry) != .None {
					return
				}
				crl.unhandled_critical ||= !known
			}
			append(&revoked, serial)
		}
	}
	crl.revoked = revoked[:]

	extensions, has_extensions, explicit_err := asn1.read_explicit(&tbs, 0)
	if explicit_err != .None {
		return
	}
	if has_extensions {
		known, read_ok := read_extensions(&extensions, CRL_EXTENSIONS[:])
		if !read_ok || asn1.done(&extensions) != .None {
			return
		}
		crl.unhandled_critical ||= !known
	}
	if asn1.done(&tbs) != .None {
		return
	}
	return crl, true
}

// Extensions understood enough to use a CRL that marks them critical.
@(private = "file")
CRL_EXTENSIONS := [?][]u8 {
	{0x55, 0x1d, 0x14}, // cRLNumber
	{0x55, 0x1d, 0x23}, // authorityKeyIdentifier
}
@(private = "file")
ENTRY_EXTENSIONS := [?][]u8 {
	{0x55, 0x1d, 0x15}, // reasonCode
	{0x55, 0x1d, 0x18}, // invalidityDate
}

// Reads `Extensions`, a SEQUENCE of extensions; `known` is false if one
// that is critical is not among `understood`.
@(private = "file")
read_extensions :: proc(cursor: ^asn1.Cursor, understood: [][]u8) -> (known: bool, ok: bool) {
	list, err := asn1.read_sequence(cursor)
	if err != .None {
		return
	}
	known = true
	for !asn1.is_empty(&list) {
		extension, extension_err := asn1.read_sequence(&list)
		if extension_err != .None {
			return
		}
		oid, oid_err := asn1.read_oid(&extension)
		if oid_err != .None {
			return
		}
		critical := false
		if tag, peek_err := asn1.peek_tag(&extension); peek_err == .None && tag == asn1.universal(.Boolean) {
			value, boolean_err := asn1.read_boolean(&extension)
			if boolean_err != .None {
				return
			}
			critical = value
		}
		if _, value_err := asn1.read_octet_string(&extension); value_err != .None || asn1.done(&extension) != .None {
			return
		}
		if critical {
			found := false
			for u in understood {
				found ||= bytes.equal(u, oid)
			}
			known &&= found
		}
	}
	return known, true
}

@(private = "file")
read_algorithm :: proc(cursor: ^asn1.Cursor) -> (oid: []u8, ok: bool) {
	identifier, err := asn1.read_sequence(cursor)
	if err != .None {
		return
	}
	read, oid_err := asn1.read_oid(&identifier)
	if oid_err != .None {
		return
	}
	// Parameters, if any (NULL for RSA), are not looked at: the algorithms
	// used here have none that matter.
	for !asn1.is_empty(&identifier) {
		if asn1.skip(&identifier) != .None {
			return
		}
	}
	return read, true
}

@(private = "file")
signature_algorithm :: proc(oid: []u8) -> x509.Signature_Algorithm {
	RSA :: [?]u8{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01}
	ECDSA :: [?]u8{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03}
	rsa, ecdsa := RSA, ECDSA
	switch {
	case len(oid) == len(rsa) + 1 && bytes.equal(oid[:len(rsa)], rsa[:]):
		switch oid[len(rsa)] {
		case 0x05:
			return .RSA_SHA1
		case 0x0b:
			return .RSA_SHA256
		case 0x0c:
			return .RSA_SHA384
		case 0x0d:
			return .RSA_SHA512
		}
	case len(oid) == len(ecdsa) + 1 && bytes.equal(oid[:len(ecdsa)], ecdsa[:]):
		switch oid[len(ecdsa)] {
		case 0x02:
			return .ECDSA_SHA256
		case 0x03:
			return .ECDSA_SHA384
		case 0x04:
			return .ECDSA_SHA512
		}
	}
	return .Unknown
}

// Adds a file of CRLs, DER one after another or PEM ("X509 CRL"), to the
// store. False if any of them cannot be read.
trust_store_add_crls :: proc(store: ^Trust_Store, data: []u8) -> bool {
	if bytes.has_prefix(data, transmute([]u8)string("-----BEGIN")) {
		rest := data
		found := false
		for len(rest) > 0 {
			block, remaining, err := pem.decode(rest)
			if err != nil || block == nil {
				break
			}
			if block.label == "X509 CRL" {
				if !trust_store_add_crls(store, block.data[:]) {
					return false
				}
				found = true
			}
			rest = remaining
		}
		return found
	}
	parts := split_certificates(data, context.temp_allocator)
	total := 0
	for der in parts {
		total += len(der)
		crl, ok := parse_crl(der)
		if !ok {
			return false
		}
		append(&store.crls, crl)
	}
	return len(parts) > 0 && total == len(data)
}

// What the CRLs say about a chain, leaf first and ending at its root, as
// verify_ek_chain gave it (each certificate with its own dates): one of
// "revoked" if one of them lists a certificate of the chain other than the
// root, "good" if for every such certificate a CRL from its issuer is current
// at `now` and does not list it, and "unknown" otherwise. `weak` is "sha1"
// if a CRL whose signature is SHA-1 was relied on.
//
// A revocation counts whatever its date and whether or not the CRL is still
// current: the maker has withdrawn what the certificate said.
//
// A certificate that is not valid at `now` is never "good": authorities
// drop a certificate from their CRLs once it has expired, so a current CRL
// that does not list it says nothing about it. A correctly signed CRL from
// the issuer that cannot be used, for a critical extension not understood
// here (a delta CRL, say), still makes "good" impossible if it lists the
// certificate; it is not taken as "revoked", since a delta CRL can list a
// certificate to take it off the list (removeFromCRL).
revocation_status :: proc(chain: []^x509.Certificate, crls: []Crl, now: time.Time) -> (status: string, weak: string) {
	if len(chain) < 2 {
		return "unknown", ""
	}
	all_good := true
	for i in 0 ..< len(chain) - 1 {
		certificate, issuer := chain[i], chain[i + 1]
		good := false
		contested := false
		for &crl in crls {
			// The certificate's own word for its issuer, which is the issuer's
			// name except where check_ek found the issuer by key identifier.
			if !bytes.equal(crl.raw_issuer, certificate.raw_issuer) {
				continue
			}
			if issuer.has_key_usage && .CRL_Sign not_in issuer.key_usage {
				continue
			}
			if check_signature(&crl.signed, issuer, true) != .None {
				continue
			}
			sha1 := crl.signed.signature_algorithm == .RSA_SHA1
			listed := false
			for serial in crl.revoked {
				listed ||= bytes.equal(serial, certificate.serial)
			}
			if crl.unhandled_critical {
				contested ||= listed
				continue
			}
			if listed {
				return "revoked", "sha1" if sha1 else ""
			}
			current :=
				time.diff(crl.this_update, now) >= 0 &&
				crl.next_update != {} &&
				!no_next_update(crl.next_update) &&
				time.diff(now, crl.next_update) > 0
			if current && !good {
				good = true
				if sha1 {
					weak = "sha1"
				}
			}
		}
		valid_now := time.diff(certificate.not_before, now) >= 0 && time.diff(now, certificate.not_after) > 0
		all_good &&= good && !contested && valid_now
	}
	if !all_good {
		return "unknown", ""
	}
	return "good", weak
}

// RFC 5280, section 5.1.2.5: a nextUpdate of 99991231235959Z means no next
// CRL is planned, so the CRL is not known to be current. core:encoding/asn1
// gives that, and any date past what time.Time holds (2262), as its largest
// value.
@(private = "file")
no_next_update :: proc(t: time.Time) -> bool {
	return t._nsec == max(i64)
}
