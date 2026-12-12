// SPDX-License-Identifier: AGPL-3.0-or-later

// The TPM makers' certificate authorities that EK certificates are checked
// against by default, built into the programs that check them. MANIFEST says
// what each one is and where it came from; tools/update-ek-roots fetches
// them again.
package ekroots

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"

import "../evidence"

ROOTS :: #load("roots.der")
INTERMEDIATES :: #load("intermediates.der")
MANIFEST :: #load("MANIFEST", string)

// The date of the collection the bundle was made from, as YYYY-MM-DD, from
// the second line of MANIFEST ("# TrustedTpm.cab of 17-November-2026, ...");
// "" if it does not say. A receiver can tell a stale bundle by it.
as_of :: proc(allocator := context.allocator) -> string {
	PREFIX :: "# TrustedTpm.cab of "
	MONTHS :: [?]string {
		"January",
		"February",
		"March",
		"April",
		"May",
		"June",
		"July",
		"August",
		"September",
		"October",
		"November",
		"December",
	}
	text := MANIFEST
	_, _ = strings.split_lines_iterator(&text)
	line, _ := strings.split_lines_iterator(&text)
	if !strings.has_prefix(line, PREFIX) {
		return ""
	}
	date := line[len(PREFIX):]
	if comma := strings.index_byte(date, ','); comma >= 0 {
		date = date[:comma]
	}
	parts := strings.split(date, "-", context.temp_allocator)
	if len(parts) != 3 {
		return ""
	}
	day, day_ok := strconv.parse_int(parts[0], 10)
	year, year_ok := strconv.parse_int(parts[2], 10)
	if !day_ok || !year_ok || day < 1 || day > 31 || year < 2000 || year > 9999 {
		return ""
	}
	months := MONTHS
	for name, i in months {
		if parts[1] == name {
			return fmt.aprintf("%04d-%02d-%02d", year, i + 1, day, allocator = allocator)
		}
	}
	return ""
}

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
	problem = add_directory(&store, directory)
	return
}

// Adds to `store` the certificates in the files of `directory`, as
// from_directory reads them: for a receiver to add an authority the bundle
// does not have yet.
add_directory :: proc(store: ^evidence.Trust_Store, directory: string) -> (problem: string) {
	entries, err := os.read_all_directory_by_path(directory, context.allocator)
	if err != nil {
		return strings.concatenate({"cannot read ", directory})
	}
	for entry in entries {
		if entry.type != .Regular {
			continue
		}
		data, read_err := os.read_entire_file(entry.fullpath, context.allocator)
		if read_err != nil {
			return strings.concatenate({"cannot read ", entry.fullpath})
		}
		evidence.trust_store_add_file(store, data)
	}
	return
}

// The certificates in the file at `path`, or in the files of the directory
// at `path`, DER or PEM: further certificates of an EK's chain, which count
// only as links (evidence.Ek_Extra).
read_chain :: proc(path: string) -> (certificates: [][]u8, problem: string) {
	files: []string
	files, problem = files_at(path)
	if problem != "" {
		return
	}
	list := make([dynamic][]u8)
	for file in files {
		data, err := os.read_entire_file(file, context.allocator)
		if err != nil {
			return nil, strings.concatenate({"cannot read ", file})
		}
		append(&list, ..evidence.certificates_in_file(data))
	}
	return list[:], ""
}

// The file at `path`, or the regular files of the directory at `path`.
@(private = "file")
files_at :: proc(path: string) -> (files: []string, problem: string) {
	if !os.is_directory(path) {
		single := make([]string, 1)
		single[0] = path
		return single, ""
	}
	entries, err := os.read_all_directory_by_path(path, context.allocator)
	if err != nil {
		return nil, strings.concatenate({"cannot read ", path})
	}
	list := make([dynamic]string)
	for entry in entries {
		if entry.type == .Regular {
			append(&list, entry.fullpath)
		}
	}
	return list[:], ""
}

// Adds to `store` the revocation lists in the file at `path`, or in the
// files of the directory at `path`, DER or PEM.
add_crls :: proc(store: ^evidence.Trust_Store, path: string) -> (problem: string) {
	files: []string
	if files, problem = files_at(path); problem != "" {
		return
	}
	for file in files {
		data, err := os.read_entire_file(file, context.allocator)
		if err != nil {
			return strings.concatenate({"cannot read ", file})
		}
		if !evidence.trust_store_add_crls(store, data) {
			return strings.concatenate({"not a revocation list lac-verify can read: ", file})
		}
	}
	return
}
