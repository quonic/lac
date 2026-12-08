// SPDX-License-Identifier: AGPL-3.0-or-later
package ekroots

import "core:log"
import "core:slice"
import "core:strings"
import "core:testing"

MANIFEST :: #load("MANIFEST", string)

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
	// P-521 key.
	testing.expect(t, chained >= 328)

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
