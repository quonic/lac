// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// Checking a certificate chain, also where core:crypto/x509 cannot. Some TPM
// makers' authorities sign with SHA-1, which x509 refuses by design, or on
// the P-521 curve, which it has no code for. x509.verify_chain takes no hook
// for a signature it cannot check, so for those chains LAC walks the chain
// itself, by the same rules, checking those signatures with RSA's SHA-1
// support and with p521.odin.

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
