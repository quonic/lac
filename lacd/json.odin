// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "core:strings"

import "../evidence"

// Writes `text` as a JSON string; see evidence.write_json_string.
write_json_string :: evidence.write_json_string

// As write_json_string, but an empty string is written as null.
write_json_string_or_null :: proc(b: ^strings.Builder, text: string) {
	if text == "" {
		strings.write_string(b, "null")
	} else {
		write_json_string(b, transmute([]u8)text)
	}
}

write_json_bool :: proc(b: ^strings.Builder, value: bool) {
	strings.write_string(b, "true" if value else "false")
}

// Writes `"sha256":"<digest>"`, or `"sha256":null,"hash_error":"<problem>"`
// when the file could not be hashed.
write_json_digest :: proc(b: ^strings.Builder, digest: string, problem: string) {
	strings.write_string(b, `"sha256":`)
	write_json_string_or_null(b, digest)
	if digest == "" {
		strings.write_string(b, `,"hash_error":`)
		write_json_string_or_null(b, problem)
	}
}
