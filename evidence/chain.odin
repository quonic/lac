// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// Checking a certificate chain, also where core:crypto/x509 cannot. Some TPM
// makers' authorities sign with SHA-1, which x509 refuses by design, or on
// the P-521 curve, which it has no code for. x509.verify_chain takes no hook
// for a signature it cannot check, so for those chains LAC walks the chain
// itself, by the same rules, checking those signatures with RSA's SHA-1
// support and with p521.odin. verify_ek_chain adds what an EK certificate's
// chain needs on top: its own rule for dates, and the one link that may be
// found by key identifier.

import "core:bytes"
import "core:crypto/hash"
import "core:crypto/rsa"
import "core:crypto/x509"
import "core:time"

// As in x509.verify_chain.
@(private = "file")
MAX_DEPTH :: 10
@(private = "file")
MAX_SIGNATURE_CHECKS :: 100

// Builds and checks a path from `leaf` to one of `roots` through
// `intermediates`, as of `now`; on success the chain is leaf first and ends
// at the root. `weak` is "sha1" if a certificate in it is signed with SHA-1,
// which was then accepted; it is "" otherwise.
//
// x509.verify_chain is asked first. Only if it finds no path and some
// signature was one it cannot check is the chain walked again here, first
// without SHA-1 and then with it, so that a path that needs no SHA-1 is
// preferred.
verify_certificate_chain :: proc(
	leaf: ^x509.Certificate,
	roots, intermediates: []^x509.Certificate,
	now: time.Time,
	allocator := context.allocator,
) -> (
	chain: []^x509.Certificate,
	weak: string,
	err: x509.Error,
) {
	chain, err = x509.verify_chain(
		leaf,
		{roots = roots, intermediates = intermediates, current_time = now},
		allocator,
	)
	if err != .Unsupported_Algorithm {
		return
	}
	for allow_sha1 in ([]bool{false, true}) {
		chain, err = walk_chain(leaf, roots, intermediates, now, allow_sha1, allocator)
		if err == .None {
			for certificate in chain[:len(chain) - 1] {
				if certificate.signature_algorithm == .RSA_SHA1 {
					weak = "sha1"
				}
			}
			return
		}
	}
	return
}

// Checks that `issuer`'s key made `certificate`'s signature, as
// x509.verify_signature does, but also where the signature is RSA with
// SHA-1 (if `allow_sha1`) or the key is on P-521. `certificate` need only
// have its signed part, signature and signature algorithm filled in, so a
// CRL can be checked with it too.
check_signature :: proc(certificate, issuer: ^x509.Certificate, allow_sha1: bool) -> x509.Error {
	// A key of another kind than the signature's did not make it. x509
	// calls that unsupported, which would make a chain that finds no issuer
	// say so too, where a maker names two authorities alike (AMD's RSA and
	// ECC "PRG-RN" are).
	if !key_fits_signature(issuer.public_key_algorithm, certificate.signature_algorithm) {
		return .Signature_Invalid
	}
	err := x509.verify_signature(certificate, issuer)
	if err != .Unsupported_Algorithm {
		return err
	}
	#partial switch certificate.signature_algorithm {
	case .RSA_SHA1:
		if !allow_sha1 || issuer.public_key_algorithm != .RSA {
			return .Unsupported_Algorithm
		}
		key: rsa.Public_Key
		if !rsa.public_key_set_bytes(&key, issuer.rsa_n, issuer.rsa_e) {
			return .Signature_Invalid
		}
		if !rsa.verify_pkcs1(&key, .Insecure_SHA1, certificate.raw_tbs, certificate.signature) {
			return .Signature_Invalid
		}
		return .None
	case .ECDSA_SHA256, .ECDSA_SHA384, .ECDSA_SHA512:
		if issuer.public_key_algorithm != .ECDSA_P521 {
			return .Unsupported_Algorithm
		}
		algorithm: hash.Algorithm
		#partial switch certificate.signature_algorithm {
		case .ECDSA_SHA256:
			algorithm = .SHA256
		case .ECDSA_SHA384:
			algorithm = .SHA384
		case:
			algorithm = .SHA512
		}
		if !p521_verify_asn1(issuer.ec_point, algorithm, certificate.raw_tbs, certificate.signature) {
			return .Signature_Invalid
		}
		return .None
	}
	return .Unsupported_Algorithm
}

// Whether a key of the kind `key` can have made a signature of the kind
// `signature`; true where either is one x509 does not know, for it to say.
@(private = "file")
key_fits_signature :: proc(key: x509.Public_Key_Algorithm, signature: x509.Signature_Algorithm) -> bool {
	if key == .Unknown || signature == .Unknown {
		return true
	}
	#partial switch signature {
	case .RSA_SHA1, .RSA_SHA256, .RSA_SHA384, .RSA_SHA512, .RSA_PSS:
		return key == .RSA
	case .ECDSA_SHA256, .ECDSA_SHA384, .ECDSA_SHA512:
		return key == .ECDSA_P256 || key == .ECDSA_P384 || key == .ECDSA_P521
	case .Ed25519:
		return key == .Ed25519
	}
	return true
}

@(private = "file")
Walk :: struct {
	roots, intermediates: []^x509.Certificate,
	now:                  time.Time,
	allow_sha1:           bool,
	budget:               int,
	saw_unsupported:      bool,
	path:                 [dynamic]^x509.Certificate,
}

// The rules are those of x509.verify_chain (RFC 5280, section 6.1): every
// certificate but the root valid at `now`, each issued by the next by name
// and signature, each issuer below the root a CA that may sign certificates
// (keyCertSign, if it says) within its path length, and no critical
// extension that is not understood. The root is trusted as given: it must
// be valid at `now`, and its own signature, CA flags and path length are
// not checked. One difference: x509 enforces name constraints, which no TPM
// maker's authority has; this walk does not, and refuses a path where any
// certificate has them.
@(private)
walk_chain :: proc(
	leaf: ^x509.Certificate,
	roots, intermediates: []^x509.Certificate,
	now: time.Time,
	allow_sha1: bool,
	allocator := context.allocator,
) -> (
	chain: []^x509.Certificate,
	err: x509.Error,
) {
	if leaf.unhandled_critical {
		return nil, .Unhandled_Critical_Extension
	}
	if time.diff(now, leaf.not_before) > 0 {
		return nil, .Not_Yet_Valid
	}
	if time.diff(leaf.not_after, now) > 0 {
		return nil, .Expired
	}
	w := Walk {
		roots         = roots,
		intermediates = intermediates,
		now           = now,
		allow_sha1    = allow_sha1,
		budget        = MAX_SIGNATURE_CHECKS,
		path          = make([dynamic]^x509.Certificate, 0, MAX_DEPTH + 1, allocator),
	}
	append(&w.path, leaf)
	if walk_to_anchor(&w, leaf, 0) {
		return w.path[:], .None
	}
	delete(w.path)
	return nil, .Unsupported_Algorithm if w.saw_unsupported else .Unknown_Authority
}

@(private = "file")
walk_to_anchor :: proc(w: ^Walk, certificate: ^x509.Certificate, depth: int) -> bool {
	if depth >= MAX_DEPTH {
		return false
	}
	// Issuers already below the next one, not counting the leaf or
	// certificates an authority issued itself (RFC 5280, 6.1.4 (l)).
	below := 0
	for c in w.path[1:] {
		if !bytes.equal(c.raw_subject, c.raw_issuer) {
			below += 1
		}
	}

	for root in w.roots {
		if !bytes.equal(root.raw_subject, certificate.raw_issuer) || root.unhandled_critical || !x509.valid_at(root, w.now) {
			continue
		}
		if w.budget <= 0 {
			return false
		}
		w.budget -= 1
		#partial switch check_signature(certificate, root, w.allow_sha1) {
		case .None:
			append(&w.path, root)
			if !has_name_constraints(w.path[:]) {
				return true
			}
			pop(&w.path)
		case .Unsupported_Algorithm:
			w.saw_unsupported = true
		}
	}

	for issuer in w.intermediates {
		if issuer == certificate || !bytes.equal(issuer.raw_subject, certificate.raw_issuer) {
			continue
		}
		in_path := false
		for c in w.path {
			in_path ||= c == issuer
		}
		if in_path || !issuer_usable(issuer, w.now, below) {
			continue
		}
		if w.budget <= 0 {
			return false
		}
		w.budget -= 1
		#partial switch check_signature(certificate, issuer, w.allow_sha1) {
		case .None:
			append(&w.path, issuer)
			if walk_to_anchor(w, issuer, depth + 1) {
				return true
			}
			pop(&w.path)
		case .Unsupported_Algorithm:
			w.saw_unsupported = true
		}
	}
	return false
}

@(private = "file")
issuer_usable :: proc(issuer: ^x509.Certificate, now: time.Time, below: int) -> bool {
	return(
		!issuer.unhandled_critical &&
		issuer.basic_constraints_valid &&
		issuer.is_ca &&
		(!issuer.has_key_usage || .Key_Cert_Sign in issuer.key_usage) &&
		(issuer.max_path_len < 0 || below <= issuer.max_path_len) &&
		x509.valid_at(issuer, now) \
	)
}

@(private = "file")
has_name_constraints :: proc(path: []^x509.Certificate) -> bool {
	NAME_CONSTRAINTS :: [?]u8{0x55, 0x1d, 0x1e}
	oid := NAME_CONSTRAINTS
	for certificate in path {
		for extension in certificate.extensions {
			if bytes.equal(extension.oid, oid[:]) {
				return true
			}
		}
	}
	return false
}

// Checks the chain of an EK certificate, `leaf`, to one of `roots` through
// `intermediates` (the bundled authorities and any the receiver added) and
// `held` (the certificates the TPM holds besides its EK certificates). On
// success the chain is leaf first and ends at the root, `weak` is as
// verify_certificate_chain says, and `matched_by` says how the EK
// certificate's own issuer was found: "name" or "key_id".
//
// Dates: the EK certificate is checked as of its own start of validity,
// since it is a maker's statement about a key it made, which does not stop
// being true when an authority above it expires. Each certificate above it,
// the root too, must be valid either then or `now`: makers' authorities
// expire before the EK certificates they issued, and the ones a TPM holds
// may have been certified again after it was made, so as to start later.
// That is decided here for each certificate by itself, before a path is
// built; the path is then built and checked as of the EK certificate's
// start, with each certificate that passed given to it as a copy valid at
// that time, so that everything else about it is checked as before.
//
// Issuer: every link is found by name, as RFC 5280 has it, except where no
// certificate at all has the name the EK certificate gives as its issuer.
// Then, for that one link, a certificate the TPM holds can take its place if
// its subject key identifier is the EK certificate's authority key
// identifier and its key verifies the EK certificate's signature: a TPM
// whose firmware authority was certified again under a new name, with the
// same key, holds the new certificate, while its EK certificates still give
// the old name (AMD Pluton's do). That certificate must be an authority
// allowed to issue it, and the chain above it is found by name.
verify_ek_chain :: proc(
	leaf: ^x509.Certificate,
	roots, intermediates, held: []^x509.Certificate,
	now: time.Time,
	allocator := context.allocator,
) -> (
	chain: []^x509.Certificate,
	weak: string,
	matched_by: string,
	err: x509.Error,
) {
	at := leaf.not_before
	dated: Dated
	dated_roots := in_date(&dated, roots, at, now, allocator)
	dated_intermediates := in_date(&dated, intermediates, at, now, allocator)
	dated_held := in_date(&dated, held, at, now, allocator)
	pool := make([dynamic]^x509.Certificate, 0, len(dated_intermediates) + len(dated_held), allocator)
	append(&pool, ..dated_intermediates)
	append(&pool, ..dated_held)

	named := false
	for list in ([][]^x509.Certificate{roots, intermediates, held}) {
		for certificate in list {
			named ||= bytes.equal(certificate.raw_subject, leaf.raw_issuer)
		}
	}
	if named {
		matched_by = "name"
		chain, weak, err = verify_certificate_chain(leaf, dated_roots, pool[:], at, allocator)
	} else {
		matched_by = "key_id"
		chain, weak, err = verify_by_key_id(leaf, dated_roots, pool[:], dated_held, at, allocator)
	}
	if err != .None {
		return nil, "", "", err
	}
	// The originals, with their own dates, for what is made of the chain
	// afterwards (whether a CRL can vouch for each, say).
	for &certificate in chain[1:] {
		for c, i in dated.copies {
			if c == certificate {
				certificate = dated.originals[i]
				break
			}
		}
	}
	return
}

@(private = "file")
Dated :: struct {
	originals, copies: [dynamic]^x509.Certificate,
}

// The certificates of `list` valid at `at` or at `now`, each as a copy whose
// validity is `at` alone.
@(private = "file")
in_date :: proc(dated: ^Dated, list: []^x509.Certificate, at, now: time.Time, allocator := context.allocator) -> []^x509.Certificate {
	kept := make([dynamic]^x509.Certificate, 0, len(list), allocator)
	for certificate in list {
		if !x509.valid_at(certificate, at) && !x509.valid_at(certificate, now) {
			continue
		}
		c := new_clone(certificate^, allocator)
		c.not_before = at
		c.not_after = at
		append(&dated.originals, certificate)
		append(&dated.copies, c)
		append(&kept, c)
	}
	return kept[:]
}

// The link from `leaf` to one of `held` by key identifier, then the rest of
// the chain from there by name. The rest is built with that certificate in
// the leaf's place, so what it cannot see is checked here: that the
// certificate may issue others, and the path lengths of those above it, for
// which it counts. A path in which any certificate has name constraints is
// refused, as walk_chain refuses it: their check would leave out the leaf.
@(private = "file")
verify_by_key_id :: proc(
	leaf: ^x509.Certificate,
	roots, intermediates, held: []^x509.Certificate,
	at: time.Time,
	allocator := context.allocator,
) -> (
	chain: []^x509.Certificate,
	weak: string,
	err: x509.Error,
) {
	if leaf.unhandled_critical {
		return nil, "", .Unhandled_Critical_Extension
	}
	if !x509.valid_at(leaf, at) {
		return nil, "", .Expired
	}
	saw_unsupported := false
	// Without SHA-1 first, as verify_certificate_chain prefers.
	for allow_sha1 in ([]bool{false, true}) {
		for issuer in held {
			if len(leaf.authority_key_id) == 0 ||
			   !bytes.equal(issuer.subject_key_id, leaf.authority_key_id) ||
			   !issuer_usable(issuer, at, 0) {
				continue
			}
			#partial switch check_signature(leaf, issuer, allow_sha1) {
			case .None:
			case .Unsupported_Algorithm:
				saw_unsupported = true
				continue
			case:
				continue
			}
			rest, rest_weak, rest_err := verify_certificate_chain(issuer, roots, intermediates, at, allocator)
			if rest_err == .Unsupported_Algorithm {
				saw_unsupported = true
			}
			if rest_err != .None {
				continue
			}
			full := make([]^x509.Certificate, len(rest) + 1, allocator)
			full[0] = leaf
			copy(full[1:], rest)
			if !path_lengths_kept(full) || has_name_constraints(full) {
				continue
			}
			weak = rest_weak
			if leaf.signature_algorithm == .RSA_SHA1 {
				weak = "sha1"
			}
			return full, weak, .None
		}
	}
	return nil, "", .Unsupported_Algorithm if saw_unsupported else .Unknown_Authority
}

// Whether each authority between the leaf and the root of `chain` has no
// more authorities below it than its path length allows, counting as
// RFC 5280 (6.1.4 (l)) does.
@(private = "file")
path_lengths_kept :: proc(chain: []^x509.Certificate) -> bool {
	below := 0
	for i in 1 ..< len(chain) - 1 {
		c := chain[i]
		if c.max_path_len >= 0 && below > c.max_path_len {
			return false
		}
		if !bytes.equal(c.raw_subject, c.raw_issuer) {
			below += 1
		}
	}
	return true
}
