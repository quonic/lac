// SPDX-License-Identifier: AGPL-3.0-or-later

// The TPM makers' certificate authorities that EK certificates are checked
// against by default, built into the programs that check them. MANIFEST says
// what each one is and where it came from; tools/update-ek-roots fetches
// them again.
package ekroots

import "core:os"
import "core:strings"

import "../evidence"

ROOTS :: #load("roots.der")
INTERMEDIATES :: #load("intermediates.der")

// A store holding the bundled authorities.
bundled :: proc() -> (store: evidence.Trust_Store) {
	roots, intermediates := ROOTS, INTERMEDIATES
	evidence.trust_store_add(&store, roots, true)
	evidence.trust_store_add(&store, intermediates, false)
	return
}

// A store holding the certificates in the files of `directory`, DER or PEM,
// those that issued themselves as roots, to use instead of the bundled ones.
from_directory :: proc(directory: string) -> (store: evidence.Trust_Store, problem: string) {
	entries, err := os.read_all_directory_by_path(directory, context.allocator)
	if err != nil {
		return {}, strings.concatenate({"cannot read ", directory})
	}
	for entry in entries {
		if entry.type != .Regular {
			continue
		}
		data, read_err := os.read_entire_file(entry.fullpath, context.allocator)
		if read_err != nil {
			return {}, strings.concatenate({"cannot read ", entry.fullpath})
		}
		evidence.trust_store_add_file(&store, data)
	}
	return
}
