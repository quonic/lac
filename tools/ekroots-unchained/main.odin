// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Prints the bundled intermediates (ekroots/) that do not chain to a bundled
// root, one "unchained <SHA-256> <reason> <subject>" line each, for
// tools/update-ek-roots to write to MANIFEST. Build it after the bundle is
// written: the certificates are built in.

import "core:fmt"

import "../../ekroots"

main :: proc() {
	store := ekroots.bundled()
	for u in ekroots.unchained(&store) {
		fmt.printfln("unchained %s %s %s", u.sha256, u.reason, u.subject)
	}
}
