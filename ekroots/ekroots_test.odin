// SPDX-License-Identifier: AGPL-3.0-or-later
package ekroots

import "core:crypto/x509"
import "core:log"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"

import "../evidence"

// The lines of MANIFEST whose first or second word is `word`.
@(private = "file")
manifest_lines :: proc(word: string, position: int) -> [][]string {
	lines := make([dynamic][]string, context.temp_allocator)
	text := MANIFEST
	for line in strings.split_lines_iterator(&text) {
		if strings.has_prefix(line, "#") {
			continue
		}
		fields := strings.split_n(line, " ", 4, context.temp_allocator)
		if len(fields) > position && fields[position] == word {
			append(&lines, fields)
		}
	}
	return lines[:]
}

@(test)
the_bundle_says_how_old_it_is :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	date := as_of()
	testing.expect_value(t, len(date), len("2026-11-17"))
	// The date MANIFEST's second line gives, in the cab's own words.
	text := MANIFEST
	_, _ = strings.split_lines_iterator(&text)
	line, _ := strings.split_lines_iterator(&text)
	testing.expectf(t, date != "" && strings.has_prefix(line, "# TrustedTpm.cab of "), "%q from %q", date, line)
	if strings.contains(line, "17-November-2026") {
		testing.expect_value(t, date, "2026-11-17")
	}
}

// tools/update-ek-roots goes on without checking the cab's signature where
// osslsigncode is not installed, and says so on MANIFEST's third line. A
// bundle made that way would have every receiver trust authorities nobody
// checked came from Microsoft, so it fails here, and with it `make`, rather
// than relying on whoever refreshed it to read that line.
@(test)
the_bundle_was_made_from_a_checked_cab :: proc(t: ^testing.T) {
	CHECKED :: "# Its signature: checked with osslsigncode against tools/microsoft-root-ca-2011.pem"
	text := MANIFEST
	_, _ = strings.split_lines_iterator(&text)
	_, _ = strings.split_lines_iterator(&text)
	line, _ := strings.split_lines_iterator(&text)
	testing.expectf(t, line == CHECKED, "MANIFEST's third line is %q; run tools/update-ek-roots again with osslsigncode installed", line)
}

@(test)
every_bundled_certificate_is_read :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := bundled()
	testing.expect_value(t, store.unreadable, 0)
	testing.expect_value(t, len(store.roots), len(manifest_lines("roots", 1)))
	testing.expect_value(t, len(store.intermediates), len(manifest_lines("intermediates", 1)))
}

// Not every intermediate chains to a root; MANIFEST lists those that do not
// and why, and this checks that the list is what lac-verify's code makes of
// the bundle, so that a change to either shows.
@(test)
most_bundled_intermediates_chain_to_a_bundled_root :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := bundled()
	found := unchained(&store)
	for u in found {
		log.infof("does not chain, %s: %s", u.reason, u.subject)
	}
	chained := len(store.intermediates) - len(found)
	log.infof("%d of %d bundled intermediates chain to a bundled root", chained, len(store.intermediates))
	// 328 of 335 when this was written: 260 that core:crypto/x509 checks
	// alone, 34 through a certificate signed with SHA-1 and 34 through a
	// P-521 key. 331 since an issuer valid now is accepted as well as one
	// valid at the intermediate's start.
	testing.expect(t, chained >= 331)

	computed := make([dynamic]string)
	for u in found {
		append(&computed, strings.concatenate({u.sha256, " ", u.reason}))
	}
	listed := make([dynamic]string)
	for fields in manifest_lines("unchained", 0) {
		append(&listed, strings.concatenate({fields[1], " ", fields[2]}))
	}
	slice.sort(computed[:])
	slice.sort(listed[:])
	testing.expectf(t, slice.equal(computed[:], listed[:]), "MANIFEST lists as not chaining %v; they are %v", listed, computed)
}

// A directory added to the bundle: an EK certificate from its authority
// verifies, and the bundled authorities are still there and still chain.
@(test)
an_authority_can_be_added_to_the_bundle :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	DIRECTORY :: #directory + "/../evidence/testdata/swtpm"
	EK :: #load("../evidence/testdata/swtpm/ek-rsa2048.der")

	bundle := bundled()
	store := bundled()
	testing.expect_value(t, add_directory(&store, DIRECTORY), "")
	testing.expect_value(t, len(store.roots), len(bundle.roots) + 1)

	ek, err := x509.parse(EK)
	testing.expect_value(t, err, x509.Error.None)
	chain, _, chain_err := evidence.verify_certificate_chain(&ek, store.roots[:], store.intermediates[:], ek.not_before)
	testing.expect_value(t, chain_err, x509.Error.None)
	if chain_err == .None {
		root, _ := x509.parse_dn(chain[len(chain) - 1].raw_subject)
		testing.expect_value(t, x509.dn_string(root), "CN=swtpm-localca-rootca")
	}
	// Not with the bundle alone.
	_, _, chain_err = evidence.verify_certificate_chain(&ek, bundle.roots[:], bundle.intermediates[:], ek.not_before)
	testing.expect_value(t, chain_err, x509.Error.Unknown_Authority)

	// The bundled ones still chain as before.
	testing.expect_value(t, len(unchained(&store)), len(unchained(&bundle)))

	testing.expect(t, add_directory(&store, DIRECTORY + "/none") != "")
}

// Every file given with --crl must be readable as revocation lists; one that
// is not stops the check, and the problem names it, so that the receiver
// knows which to take out or fetch again.
@(test)
a_revocation_list_that_cannot_be_read_is_named :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	GOOD := #load("../evidence/testdata/crls/ca-empty.crl")
	NOT_A_LIST := #load("../evidence/testdata/crls/crl-ca.der")
	directory, err := os.make_directory_temp("", "lac-crls-*", context.temp_allocator)
	testing.expect_value(t, err, nil)
	defer os.remove_all(directory)
	good := strings.concatenate({directory, "/good.crl"}, context.temp_allocator)
	bad := strings.concatenate({directory, "/bad.crl"}, context.temp_allocator)
	testing.expect_value(t, os.write_entire_file(good, GOOD), nil)

	store: evidence.Trust_Store
	testing.expect_value(t, add_crls(&store, directory), "")
	testing.expect_value(t, len(store.crls), 1)

	// A certificate, a list cut short, and nothing at all.
	for data in ([][]u8{NOT_A_LIST, GOOD[:len(GOOD) - 1], {}}) {
		testing.expect_value(t, os.write_entire_file(bad, data), nil)
		store = {}
		testing.expect_value(t, add_crls(&store, directory), strings.concatenate({"not a revocation list lac-verify can read: ", bad}, context.temp_allocator))
		store = {}
		testing.expect_value(t, add_crls(&store, bad), strings.concatenate({"not a revocation list lac-verify can read: ", bad}, context.temp_allocator))
	}
	missing := strings.concatenate({directory, "/missing.crl"}, context.temp_allocator)
	testing.expect_value(t, add_crls(&store, missing), strings.concatenate({"cannot read ", missing}, context.temp_allocator))
}
