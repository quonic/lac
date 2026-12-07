// SPDX-License-Identifier: AGPL-3.0-or-later
package ekroots

import "core:crypto/x509"
import "core:log"
import "core:strings"
import "core:testing"

MANIFEST :: #load("MANIFEST", string)

@(test)
every_bundled_certificate_is_read :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := bundled()
	testing.expect_value(t, store.unreadable, 0)

	roots, intermediates := 0, 0
	text := MANIFEST
	for line in strings.split_lines_iterator(&text) {
		switch {
		case strings.contains(line, " roots "):
			roots += 1
		case strings.contains(line, " intermediates "):
			intermediates += 1
		}
	}
	testing.expect_value(t, len(store.roots), roots)
	testing.expect_value(t, len(store.intermediates), intermediates)
}

// Not every intermediate can be checked: some are signed with SHA-1 or on
// the P-521 curve, which core:crypto/x509 does not verify, and an EK
// certificate below them fails its check. This says how many, so that a
// change shows.
@(test)
most_bundled_intermediates_chain_to_a_bundled_root :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	store := bundled()
	chained := 0
	failures: map[x509.Error]int
	for intermediate in store.intermediates {
		_, err := x509.verify_chain(
			intermediate,
			{roots = store.roots[:], intermediates = store.intermediates[:], current_time = intermediate.not_before},
		)
		if err == .None {
			chained += 1
		} else {
			failures[err] += 1
		}
	}
	log.infof("%d of %d bundled intermediates chain to a bundled root; the rest: %v", chained, len(store.intermediates), failures)
	// 260 of 334 when this was written.
	testing.expect(t, chained >= 250)
}
