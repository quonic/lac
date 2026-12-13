// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// The TPM's endorsement key and its maker's certificate for it. A
// certificate that chains to a maker's root says that the key is in a TPM
// that maker made, which is what tells a real TPM from a program acting as
// one. On its own it says nothing about the key that signed a quote: lacd
// sends the EK along with the attestation, unsigned, and anything could have
// been put there. Credential activation (credential.odin) is what shows the
// quote's key and the EK are in the same TPM.

import "core:bytes"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/asn1"
import "core:encoding/pem"
import "core:fmt"
import "core:strings"
import "core:time"

TPM_ALG_RSA :: 0x0001
TPM_ALG_ECC :: 0x0023
TPM_ECC_NIST_P256 :: 0x0003
TPM_ECC_NIST_P384 :: 0x0004

// An endorsement key as lacd reads it from the TPM: the template it was
// made from, the NV index its certificate is kept at, its public area (a
// TPMT_PUBLIC) and the certificate, if the TPM has one.
Ek :: struct {
	template:    string,
	nv_index:    u32,
	public:      []u8,
	certificate: []u8,
}

// The parts of a TPMT_PUBLIC that matter here.
Tpm_Public :: struct {
	type:           u16,
	name_alg:       u16,
	attributes:     u32,
	policy:         []u8,
	symmetric:      u16,
	symmetric_bits: u16,
	symmetric_mode: u16,
	scheme:         u16,
	scheme_hash:    u16,
	// RSA
	rsa_bits:       u16,
	rsa_exponent:   u32,
	rsa_n:          []u8,
	// ECC
	curve:          u16,
	ecc_x:          []u8,
	ecc_y:          []u8,
}

parse_tpm_public :: proc(data: []u8) -> (p: Tpm_Public, ok: bool) {
	r := Reader{data, true}
	p.type = u16(take_number(&r, 2))
	p.name_alg = u16(take_number(&r, 2))
	p.attributes = u32(take_number(&r, 4))
	p.policy = take_sized(&r)
	switch p.type {
	case TPM_ALG_RSA, TPM_ALG_ECC:
	case:
		return {}, false
	}
	p.symmetric = u16(take_number(&r, 2))
	if p.symmetric != TPM_ALG_NULL {
		p.symmetric_bits = u16(take_number(&r, 2))
		p.symmetric_mode = u16(take_number(&r, 2))
	}
	p.scheme = u16(take_number(&r, 2))
	if p.scheme != TPM_ALG_NULL {
		p.scheme_hash = u16(take_number(&r, 2))
	}
	if p.type == TPM_ALG_RSA {
		p.rsa_bits = u16(take_number(&r, 2))
		p.rsa_exponent = u32(take_number(&r, 4))
		p.rsa_n = take_sized(&r)
	} else {
		p.curve = u16(take_number(&r, 2))
		if kdf := take_number(&r, 2); kdf != TPM_ALG_NULL {
			take(&r, 2)
		}
		p.ecc_x = take_sized(&r)
		p.ecc_y = take_sized(&r)
	}
	ok = r.ok && len(r.data) == 0
	return
}

TPM_ALG_NULL :: 0x0010

// DER certificates stored one after another, as in an NV index or a bundle.
// Whatever follows the last whole one (padding, as some TPMs fill an index
// with) is ignored.
split_certificates :: proc(data: []u8, allocator := context.allocator) -> [][]u8 {
	list := make([dynamic][]u8, allocator)
	data := data
	for len(data) >= 2 && data[0] == 0x30 {
		length, header := 0, 0
		switch {
		case data[1] < 0x80:
			length, header = int(data[1]), 2
		case data[1] == 0x81 && len(data) >= 3:
			length, header = int(data[2]), 3
		case data[1] == 0x82 && len(data) >= 4:
			length, header = int(data[2]) << 8 | int(data[3]), 4
		case data[1] == 0x83 && len(data) >= 5:
			length, header = int(data[2]) << 16 | int(data[3]) << 8 | int(data[4]), 5
		case:
			return list[:]
		}
		if header + length > len(data) {
			break
		}
		append(&list, data[:header + length])
		data = data[header + length:]
	}
	return list[:]
}

// The certificates an EK certificate may chain through and to.
Trust_Store :: struct {
	roots:         [dynamic]^x509.Certificate,
	intermediates: [dynamic]^x509.Certificate,
	// Certificates given that could not be read.
	unreadable:    int,
	// Revocation lists the receiver gave; see crl.odin.
	crls:          [dynamic]Crl,
}

// Adds DER certificates, one after another, to the store. With `sort`,
// those that issued themselves become roots and the rest intermediates.
// The data must outlive the store.
trust_store_add :: proc(store: ^Trust_Store, data: []u8, as_root: bool, sort := false) {
	for der in split_certificates(data, context.temp_allocator) {
		certificate, ok := parse_certificate(der)
		if !ok {
			store.unreadable += 1
			continue
		}
		root := as_root
		if sort {
			root = bytes.equal(certificate.raw_subject, certificate.raw_issuer)
		}
		append(&store.roots if root else &store.intermediates, certificate)
	}
}

// Adds a file of certificates: DER one after another, or PEM.
trust_store_add_file :: proc(store: ^Trust_Store, data: []u8) {
	if !bytes.has_prefix(data, transmute([]u8)string("-----BEGIN")) {
		trust_store_add(store, data, false, sort = true)
		return
	}
	rest := data
	for len(rest) > 0 {
		block, remaining, err := pem.decode(rest)
		if err != nil || block == nil {
			break
		}
		if block.label == "CERTIFICATE" {
			trust_store_add(store, block.data[:], false, sort = true)
		}
		rest = remaining
	}
}

// The certificates in a file: DER one after another, or PEM.
certificates_in_file :: proc(data: []u8, allocator := context.allocator) -> [][]u8 {
	if !bytes.has_prefix(data, transmute([]u8)string("-----BEGIN")) {
		return split_certificates(data, allocator)
	}
	list := make([dynamic][]u8, allocator)
	rest := data
	for len(rest) > 0 {
		block, remaining, err := pem.decode(rest, allocator)
		if err != nil || block == nil {
			break
		}
		if block.label == "CERTIFICATE" {
			append(&list, ..split_certificates(block.data[:], allocator))
		}
		rest = remaining
	}
	return list[:]
}

// Parses a certificate for checking an EK's chain. A critical extension
// naming certificate policies is not taken as a reason to refuse it: lac
// asks for no particular policy, so there is nothing in it to obey, and
// several makers mark it critical.
@(private = "file")
parse_certificate :: proc(der: []u8) -> (certificate: ^x509.Certificate, ok: bool) {
	parsed, err := x509.parse(der)
	if err != .None {
		return nil, false
	}
	if parsed.unhandled_critical {
		HANDLED := [?][]u8 {
			{0x55, 0x1d, 0x0e}, // subjectKeyIdentifier
			{0x55, 0x1d, 0x0f}, // keyUsage
			{0x55, 0x1d, 0x11}, // subjectAltName
			{0x55, 0x1d, 0x13}, // basicConstraints
			{0x55, 0x1d, 0x1e}, // nameConstraints
			{0x55, 0x1d, 0x20}, // certificatePolicies
			{0x55, 0x1d, 0x23}, // authorityKeyIdentifier
			{0x55, 0x1d, 0x25}, // extKeyUsage
		}
		other := false
		for extension in parsed.extensions {
			if !extension.critical {
				continue
			}
			known := false
			for oid in HANDLED {
				known ||= bytes.equal(extension.oid, oid)
			}
			other ||= !known
		}
		parsed.unhandled_critical = other
	}
	certificate = new(x509.Certificate)
	certificate^ = parsed
	return certificate, true
}

// What checking the EK came to.
Ek_Check :: struct {
	verified:          bool,
	problem:           string,
	template:          string,
	// "x509:<SHA-256>" of the certificate checked, and where it came from:
	// "tpm", "supplied" (kept by the machine outside the TPM) or "receiver"
	// (--ek-cert).
	certificate:       string,
	certificate_from:  string,
	// From the certificate: the TPM's maker, model and firmware version, as
	// the maker wrote them, and who issued it.
	manufacturer:      string,
	model:             string,
	version:           string,
	issuer:            string,
	// For a chain that verified, how the EK certificate's issuer was found:
	// "name", or "key_id" where no certificate has the name it gives and a
	// certificate the TPM holds has its key (see verify_ek_chain).
	issuer_matched_by: string,
	// The root the chain ends at, if it verified.
	root:              string,
	// The date of the bundled authorities (ekroots.as_of), where they were
	// checked against; set by the caller, which knows.
	roots_as_of:       string,
	// Why the certificates the machine sent apart from the attestation
	// (certificates.odin) were not used, if they were given and could not
	// be put together; set by the caller. The check is then made without
	// them.
	certificates_problem: string,
	// Which lists of those certificates there were pieces of, if the
	// receiver gave them and they could be put together; nil if it gave none
	// (no --certificates) or they could not be. Set by the caller. Tells a
	// list the machine sent empty, as one piece of size 0, from one that was
	// not passed on.
	certificates_given: Maybe(bit_set[Certificate_List]),
	// "sha1" if the chain verified only by accepting a signature made with
	// SHA-1, which is broken for collisions, or a revocation list signed so
	// was relied on; "" if nothing weak was.
	weak:              string,
	// For a chain that verified: "revoked" if a revocation list the receiver
	// gave withdraws a certificate of it (and then `verified` is false and
	// `problem` "revoked"), "good" if current lists from every issuer in it
	// say none is, and "unknown" otherwise. See crl.odin.
	revocation:        string,
	not_before:        string,
	not_after:         string,
	// The EK's public area, in hex.
	public:            string,
	// The name to remember or ban the TPM by, from the EK's key alone; see
	// ek_id.
	id:                string,
}

// Certificates for the EKs from elsewhere than the TPM. Nothing about where
// one came from makes it count for more: an EK certificate counts only if it
// is for one of the keys and chains to a root in the store, and a further
// certificate only as a link of such a chain, found by name, never as a
// root (those that issued themselves are left out).
Ek_Extra :: struct {
	// EK certificates and further certificates of their chain the machine
	// keeps outside the TPM (lac-ek-fetch fetches them from the TPM's
	// maker), which lacd sends apart from the attestation
	// (certificates.odin).
	supplied:       [][]u8,
	supplied_chain: [][]u8,
	// An EK certificate the receiver fetched itself (--ek-cert), nil if
	// none; if given, it is the only one tried. And further certificates of
	// the chain the receiver fetched (--ek-chain).
	receiver:       []u8,
	receiver_chain: [][]u8,
}

// Checks the EKs a TPM gave: that one of them has a certificate, that it is
// for that key, and that it chains to a root in `store`. `chain` holds
// further certificates the TPM gave (its chain indices, which lacd sends
// apart from the attestation), and `extra` those from elsewhere, each
// matched to whichever key it is for. The verdict's `certificate_from` says
// where the certificate checked came from.
//
// verify_ek_chain says how the chain is checked: the EK certificate as of
// its own start of validity, each authority above it as of then or `now`,
// and the EK certificate's own issuer by key identifier among the
// certificates in `chain` where no certificate has its name. Whether a
// revocation list is current is judged as of `now` too, which is the time
// of the check if zero.
check_ek :: proc(
	keys: []Ek,
	chain: [][]u8,
	extra: Ek_Extra,
	store: ^Trust_Store,
	allocator := context.allocator,
	now := time.Time{},
) -> (
	check: Ek_Check,
) {
	context.allocator = allocator
	now := now
	if now == {} {
		now = time.now()
	}
	if len(keys) == 0 {
		check.problem = "no endorsement key"
		return
	}

	Candidate :: struct {
		key:         Ek,
		certificate: []u8,
		from:        string,
	}
	candidates := make([dynamic]Candidate, context.temp_allocator)
	if extra.receiver != nil {
		for key in keys {
			append(&candidates, Candidate{key, extra.receiver, "receiver"})
		}
	} else {
		// The TPM's own first, so that where both are there, the verdict
		// says the TPM's.
		for key in keys {
			if key.certificate != nil {
				append(&candidates, Candidate{key, key.certificate, "tpm"})
			}
		}
		for certificate in extra.supplied {
			for key in keys {
				append(&candidates, Candidate{key, certificate, "supplied"})
			}
		}
	}
	if len(candidates) == 0 {
		check.problem = "no certificate"
		check.template = keys[0].template
		check.public = strings.clone(to_hex(keys[0].public))
		check.id = ek_id(keys[0].public)
		return
	}

	// Kept apart from the bundled ones: only these may be an EK
	// certificate's issuer by key identifier.
	held := make([dynamic]^x509.Certificate, context.temp_allocator)
	for der in chain {
		if certificate, ok := parse_certificate(der); ok {
			append(&held, certificate)
		}
	}
	// Those from elsewhere are links found by name, as the bundled
	// intermediates are.
	intermediates := make([dynamic]^x509.Certificate, context.temp_allocator)
	append(&intermediates, ..store.intermediates[:])
	for list in ([][][]u8{extra.supplied_chain, extra.receiver_chain}) {
		for der in list {
			if certificate, ok := parse_certificate(der); ok && !bytes.equal(certificate.raw_subject, certificate.raw_issuer) {
				append(&intermediates, certificate)
			}
		}
	}

	first: Ek_Check
	for candidate, i in candidates {
		result := check_one(candidate.key, candidate.certificate, store, intermediates[:], held[:], now)
		result.certificate_from = candidate.from
		if result.verified {
			return result
		}
		// With a fetched certificate, the keys it is not for say little; a
		// revoked certificate says the most.
		if i == 0 ||
		   (first.problem == "key does not match" && result.problem != "key does not match") ||
		   (result.problem == "revoked" && first.problem != "revoked") {
			first = result
		}
	}
	return first
}

@(private = "file")
check_one :: proc(
	key: Ek,
	der: []u8,
	store: ^Trust_Store,
	intermediates, held: []^x509.Certificate,
	now: time.Time,
) -> (
	check: Ek_Check,
) {
	check.template = key.template
	check.public = strings.clone(to_hex(key.public))
	check.id = ek_id(key.public)
	check.certificate = certificate_name(der)

	leaf, readable := parse_certificate(der)
	if !readable {
		check.problem = "certificate not readable"
		return
	}
	check.issuer = name_string(leaf.raw_issuer)
	check.not_before = time_string(leaf.not_before)
	check.not_after = time_string(leaf.not_after)
	check.manufacturer, check.model, check.version = tpm_identity(leaf)

	public, parsed := parse_tpm_public(key.public)
	if !parsed {
		check.problem = "malformed endorsement key"
		return
	}
	if !same_key(public, leaf) {
		check.problem = "key does not match"
		return
	}

	verified, weak, matched_by, err := verify_ek_chain(
		leaf,
		store.roots[:],
		intermediates,
		held,
		now,
		context.temp_allocator,
	)
	if err == .None {
		check.verified = true
		check.issuer_matched_by = matched_by
		check.root = name_string(verified[len(verified) - 1].raw_subject)
		check.weak = weak
		crl_weak: string
		check.revocation, crl_weak = revocation_status(verified, store.crls[:], now)
		if check.weak == "" {
			check.weak = crl_weak
		}
		if check.revocation == "revoked" {
			check.verified = false
			check.problem = "revoked"
		}
	} else {
		check.problem = chain_problem(err)
	}
	return
}

// The name of an EK, from its public area (a TPMT_PUBLIC): "spki:" and the
// SHA-256 of its public key as a DER SubjectPublicKeyInfo, as `openssl pkey
// -pubin -outform DER` writes it, so that the name can also be made from
// the EK certificate with openssl. "" if the public area cannot be read or
// is of a key a certificate here cannot be for.
//
// It is made from the key alone. The certificate's name is not stable:
// whoever has a certificate signed with ECDSA can replace the signature's s
// with n - s, which makes a different file that still verifies, and the
// machine may send another certificate for the same key, or none. Nor is
// the whole public area: what it says besides the key (attributes, policy)
// is not what a certificate is checked against (same_key), so the machine
// could change it unnoticed. The key is what a maker certifies, and what
// activation needs the TPM to hold.
//
// A TPM has an EK for each template, each with its own name.
ek_id :: proc(public: []u8, allocator := context.allocator) -> string {
	p, parsed := parse_tpm_public(public)
	if !parsed {
		return ""
	}
	key: x509.Public_Key
	e: [4]u8
	switch p.type {
	case TPM_ALG_RSA:
		exponent := p.rsa_exponent if p.rsa_exponent != 0 else 65537
		e = {u8(exponent >> 24), u8(exponent >> 16), u8(exponent >> 8), u8(exponent)}
		key = {
			algorithm = .RSA,
			rsa_n     = p.rsa_n,
			rsa_e     = e[:],
		}
	case TPM_ALG_ECC:
		size: int
		switch p.curve {
		case TPM_ECC_NIST_P256:
			key.algorithm, size = .ECDSA_P256, 32
		case TPM_ECC_NIST_P384:
			key.algorithm, size = .ECDSA_P384, 48
		case:
			return ""
		}
		if len(p.ecc_x) > size || len(p.ecc_y) > size {
			return ""
		}
		key.ec_point = make([]u8, 1 + 2 * size, context.temp_allocator)
		key.ec_point[0] = 0x04
		copy(key.ec_point[1 + size - len(p.ecc_x):], p.ecc_x)
		copy(key.ec_point[1 + 2 * size - len(p.ecc_y):], p.ecc_y)
	}
	spki, err := x509.marshal_spki(key, context.temp_allocator)
	if err != .None {
		return ""
	}
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, spki, digest[:])
	return strings.concatenate({"spki:", to_hex(digest[:])}, allocator)
}

// What a chain that did not verify is reported as.
chain_problem :: proc(err: x509.Error) -> string {
	#partial switch err {
	case .Unknown_Authority:
		return "unknown issuer"
	case .Unsupported_Algorithm:
		return "unsupported signature algorithm"
	case .Signature_Invalid:
		return "bad signature"
	case .Unhandled_Critical_Extension:
		return "unhandled critical extension"
	}
	return strings.to_lower(fmt.tprint(err))
}

// Whether the DER certificate `der` is for the key whose public area (a
// TPMT_PUBLIC) is `public`; false if either cannot be read.
certificate_is_for_key :: proc(public: []u8, der: []u8) -> bool {
	p, parsed := parse_tpm_public(public)
	if !parsed {
		return false
	}
	certificate, err := x509.parse(der, context.temp_allocator)
	return err == .None && same_key(p, &certificate)
}

// Whether the certificate is for the key whose public area is `public`.
@(private = "file")
same_key :: proc(public: Tpm_Public, certificate: ^x509.Certificate) -> bool {
	switch public.type {
	case TPM_ALG_RSA:
		exponent := public.rsa_exponent if public.rsa_exponent != 0 else 65537
		e := [4]u8{u8(exponent >> 24), u8(exponent >> 16), u8(exponent >> 8), u8(exponent)}
		return certificate.public_key_algorithm == .RSA &&
			bytes.equal(trim_zeros(certificate.rsa_n), trim_zeros(public.rsa_n)) &&
			bytes.equal(trim_zeros(certificate.rsa_e), trim_zeros(e[:]))
	case TPM_ALG_ECC:
		size: int
		switch {
		case public.curve == TPM_ECC_NIST_P256 && certificate.public_key_algorithm == .ECDSA_P256:
			size = 32
		case public.curve == TPM_ECC_NIST_P384 && certificate.public_key_algorithm == .ECDSA_P384:
			size = 48
		case:
			return false
		}
		if len(public.ecc_x) > size || len(public.ecc_y) > size {
			return false
		}
		point := make([]u8, 1 + 2 * size, context.temp_allocator)
		point[0] = 0x04
		copy(point[1 + size - len(public.ecc_x):], public.ecc_x)
		copy(point[1 + 2 * size - len(public.ecc_y):], public.ecc_y)
		return bytes.equal(point, certificate.ec_point)
	}
	return false
}

@(private = "file")
trim_zeros :: proc(data: []u8) -> []u8 {
	data := data
	for len(data) > 0 && data[0] == 0 {
		data = data[1:]
	}
	return data
}

// The TPM's maker, model and firmware version, which the TCG has makers
// write as a directory name in the certificate's subject alternative name.
@(private = "file")
tpm_identity :: proc(certificate: ^x509.Certificate) -> (manufacturer, model, version: string) {
	SAN :: [?]u8{0x55, 0x1d, 0x11}
	MANUFACTURER :: [?]u8{0x67, 0x81, 0x05, 0x02, 0x01}
	MODEL :: [?]u8{0x67, 0x81, 0x05, 0x02, 0x02}
	VERSION :: [?]u8{0x67, 0x81, 0x05, 0x02, 0x03}
	san, manufacturer_oid, model_oid, version_oid := SAN, MANUFACTURER, MODEL, VERSION

	for extension in certificate.extensions {
		if !bytes.equal(extension.oid, san[:]) {
			continue
		}
		outer: asn1.Cursor
		asn1.cursor_init(&outer, extension.value)
		names, err := asn1.read_sequence(&outer)
		if err != .None {
			return
		}
		for !asn1.is_empty(&names) {
			tag, content, read_err := asn1.read_any(&names)
			if read_err != .None {
				return
			}
			// directoryName [4], which holds a Name.
			if tag.class != .Context_Specific || tag.number != 4 {
				continue
			}
			attributes, dn_err := x509.parse_dn(content, context.temp_allocator)
			if dn_err != .None {
				continue
			}
			for attribute in attributes {
				switch {
				case bytes.equal(attribute.oid, manufacturer_oid[:]):
					manufacturer = printable(attribute.value)
				case bytes.equal(attribute.oid, model_oid[:]):
					model = printable(attribute.value)
				case bytes.equal(attribute.oid, version_oid[:]):
					version = printable(attribute.value)
				}
			}
		}
	}
	return
}

@(private = "file")
printable :: proc(value: string) -> string {
	b := strings.builder_make()
	for ch in transmute([]u8)value {
		strings.write_byte(&b, ch if ch >= 0x20 && ch < 0x7f else '?')
	}
	return strings.to_string(b)
}

@(private = "file")
name_string :: proc(der: []u8) -> string {
	attributes, err := x509.parse_dn(der, context.temp_allocator)
	if err != .None {
		return "?"
	}
	return printable(x509.dn_string(attributes, context.temp_allocator))
}

@(private = "file")
time_string :: proc(t: time.Time) -> string {
	year, month, day := time.date(t)
	hour, minute, second := time.clock(t)
	return fmt.aprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", year, int(month), day, hour, minute, second)
}

// Writes `"ek":{...}` for a verdict.
write_ek_check :: proc(b: ^strings.Builder, check: Ek_Check) {
	fmt.sbprintf(b, `"ek":{{"verified":%v`, check.verified)
	write_fields(
		b,
		{
			{"problem", check.problem},
			{"template", check.template},
			{"certificate", check.certificate},
			{"certificate_from", check.certificate_from},
			{"manufacturer", check.manufacturer},
			{"model", check.model},
			{"version", check.version},
			{"issuer", check.issuer},
			{"issuer_matched_by", check.issuer_matched_by},
			{"root", check.root},
			{"roots_as_of", check.roots_as_of},
			{"certificates_problem", check.certificates_problem},
		},
	)
	if given, ok := check.certificates_given.?; ok {
		strings.write_string(b, `,"certificates_given":[`)
		next := 0
		for list in Certificate_List {
			if list in given {
				fmt.sbprintf(b, `%s"%s"`, "," if next > 0 else "", CERTIFICATE_LIST_NAMES[list])
				next += 1
			}
		}
		strings.write_byte(b, ']')
	}
	write_fields(
		b,
		{
			{"weak", check.weak},
			{"revocation", check.revocation},
			{"not_before", check.not_before},
			{"not_after", check.not_after},
			{"public", check.public},
			{"id", check.id},
		},
	)
	strings.write_byte(b, '}')
}

// The fields of a verdict that are strings, and left out when empty.
@(private = "file")
Field :: struct {
	name, value: string,
}

@(private = "file")
write_fields :: proc(b: ^strings.Builder, fields: []Field) {
	for field in fields {
		if field.value != "" {
			fmt.sbprintf(b, `,"%s":`, field.name)
			write_json_string(b, transmute([]u8)field.value)
		}
	}
}
