// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "core:strings"

// Writes `text` as a JSON string. Process names and file paths are chosen
// freely by whoever made them, so they are treated as untrusted bytes:
// anything outside printable ASCII becomes \u00XX. Stops at the first NUL.
write_json_string :: proc(b: ^strings.Builder, text: []u8) {
	hex := "0123456789abcdef"

	strings.write_byte(b, '"')
	for ch in text {
		if ch == 0 {
			break
		}
		if ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\' {
			strings.write_string(b, "\\u00")
			strings.write_byte(b, hex[ch >> 4])
			strings.write_byte(b, hex[ch & 0xf])
		} else {
			strings.write_byte(b, ch)
		}
	}
	strings.write_byte(b, '"')
}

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
