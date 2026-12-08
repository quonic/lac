// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// The logs of what is measured after the firmware hands over, which the
// firmware's event log does not have.
//
// systemd measures boot phases into register 11, and the machine ID and file
// systems into register 15, straight into the TPM, and writes a record of
// each into a log of its own, /run/log/systemd/tpm2-measure.log: one JSON
// object per measurement in the TCG's "canonical event log" shape, each
// preceded by an ASCII record separator (RFC 7464).
//
// The kernel's IMA extends register 10 with each file its policy measures,
// and lists them in /sys/kernel/security/ima/binary_runtime_measurements.
//
// Both grow while the machine runs, so the copy lacd keeps can hold
// measurements made after the quote. Replay therefore extends each register
// with the firmware's events and then with these logs' records, and stops
// at the first record after which it comes out as quoted; see read_boot.

import "core:crypto/hash"
import "core:encoding/json"
import "core:fmt"
import "core:strings"

// The logs lacd serves.
Measurement_Log :: enum {
	Firmware,
	Systemd,
	Ima,
}

LOG_NAMES := [Measurement_Log]string {
	.Firmware = "firmware",
	.Systemd  = "systemd",
	.Ima      = "ima",
}

// The most lacd hands out of each, and the most a receiver reads. An IMA
// log with a policy that measures much reaches several MiB.
MAX_LOG_SIZE := [Measurement_Log]int {
	.Firmware = MAX_EVENT_LOG,
	.Systemd  = MAX_EVENT_LOG,
	.Ima      = 16 << 20,
}

log_by_name :: proc(name: string) -> (log: Measurement_Log, ok: bool) {
	for candidate in Measurement_Log {
		if LOG_NAMES[candidate] == name {
			return candidate, true
		}
	}
	return {}, false
}

// One of the logs kept after boot, as read_boot is given it: its bytes as
// far as the quote covers them, or why there are none.
Runtime_Log :: struct {
	data:    []u8,
	problem: string,
}

// A measurement as either log records it, for replay.
@(private)
Runtime_Event :: struct {
	pcr:    u32,
	sha256: Digest,
}

// A record of systemd's log.
Systemd_Record :: struct {
	using event: Runtime_Event,
	// What systemd says it measured, and which kind of measurement it is
	// ("phase", "machine-id", "filesystem", ...; "" if it does not say).
	text:        string,
	type:        string,
}

// What systemd's log says, as far as its registers replayed.
Systemd_Log :: struct {
	// Set if the log was not given or could not be read.
	problem:      string,
	// Its records, and those of them the quote covers.
	records:      int,
	used:         int,
	// Those the quote covers whose digest is of their text, which is
	// systemd's own: the boot phases, "machine-id:<id>" and
	// "file-system:<...>". A volume key's record has a digest made with
	// the key, and is not listed.
	measurements: []Systemd_Measurement,
}

Systemd_Measurement :: struct {
	register: u32,
	type:     string,
	text:     string,
}

@(private = "file")
Cel_Record :: struct {
	pcr:     int,
	digests: []struct {
		hashAlg: string,
		digest:  string,
	},
	content: struct {
		text: string `json:"string"`,
		type: string `json:"eventType"`,
	},
}

// Splits systemd's log into its records. Records about systemd's NV-index
// registers, which are not platform configuration registers, are left out.
parse_systemd_log :: proc(log: []u8, allocator := context.allocator) -> (records: []Systemd_Record, problem: string) {
	list := make([dynamic]Systemd_Record, allocator)
	text := string(log)
	for part in strings.split_iterator(&text, "\x1e") {
		line := strings.trim_space(part)
		if line == "" {
			continue
		}
		record := Cel_Record {
			pcr = -1,
		}
		if json.unmarshal_string(line, &record, allocator = context.temp_allocator) != nil {
			return nil, "malformed"
		}
		if record.pcr < 0 {
			continue
		}
		if record.pcr >= PCR_COUNT {
			return nil, "malformed"
		}
		entry := Systemd_Record {
			pcr  = u32(record.pcr),
			text = strings.clone(record.content.text, allocator),
			type = strings.clone(record.content.type, allocator),
		}
		has_sha256 := false
		for digest in record.digests {
			if digest.hashAlg == "sha256" {
				if !from_hex(digest.digest, entry.sha256[:]) {
					return nil, "malformed"
				}
				has_sha256 = true
			}
		}
		if !has_sha256 {
			return nil, "a record has no SHA-256 digest"
		}
		append(&list, entry)
	}
	return list[:], ""
}

// An entry of IMA's log.
Ima_Entry :: struct {
	using event: Runtime_Event,
	// A measurement IMA could not make as it should have, such as of a
	// file that was open for writing; it extends its register with all
	// ones.
	violation:   bool,
	template:    string,
	// The file's digest, as "<algorithm>:<hex>", and its path, as the
	// template has them; "" if it has no such fields.
	digest:      string,
	path:        string,
}

// What IMA's log says, as far as register 10 replayed.
Ima_Log :: struct {
	// Set if the log was not given or could not be read.
	problem:    string,
	// Its entries, those of them the quote covers, and how many of those
	// are violations.
	entries:    int,
	used:       int,
	violations: int,
	// The rest of those the quote covers.
	files:      []Ima_File,
}

Ima_File :: struct {
	template: string,
	digest:   string,
	path:     string,
}

// Splits IMA's binary log into its entries: for each, the register, the
// SHA-1 template digest, the template's name and its data, little-endian.
// What IMA extends a SHA-256 register with is the SHA-256 of the template
// data, which for every template but the oldest, "ima", is its fields, each
// after its length; it is worked out here from the data rather than taken
// from the log. A violation is logged with a digest of zeros.
parse_ima_log :: proc(log: []u8, allocator := context.allocator) -> (entries: []Ima_Entry, problem: string) {
	MAX_TEMPLATE_NAME :: 255

	list := make([dynamic]Ima_Entry, allocator)
	r := Little_Reader{log, true}
	for len(r.data) > 0 {
		entry: Ima_Entry
		entry.pcr = u32(take_le(&r, 4))
		sha1 := take_bytes(&r, 20)
		name_length := int(take_le(&r, 4))
		if !r.ok || entry.pcr >= PCR_COUNT || name_length == 0 || name_length > MAX_TEMPLATE_NAME {
			return nil, "malformed"
		}
		entry.template = strings.clone(string(take_bytes(&r, name_length)), allocator)
		if entry.template == "ima" {
			return nil, "the \"ima\" template is not supported"
		}
		data := take_bytes(&r, int(take_le(&r, 4)))
		if !r.ok {
			return nil, "malformed"
		}
		entry.violation = all_zero_bytes(sha1)
		if entry.violation {
			entry.sha256 = 0xff
		} else {
			hash.hash_bytes_to_buffer(.SHA256, data, entry.sha256[:])
		}
		entry.digest, entry.path = file_fields(data, allocator)
		append(&list, entry)
	}
	return list[:], ""
}

// The file digest and path that the templates IMA comes with have as their
// first two fields ("d-ng" or "d-ngv2", and "n-ng"): the digest as its
// algorithm's name, a colon and a NUL, then the digest; the path up to a NUL.
@(private = "file")
file_fields :: proc(data: []u8, allocator := context.allocator) -> (digest, path: string) {
	r := Little_Reader{data, true}
	digest_field := take_bytes(&r, int(take_le(&r, 4)))
	path_field := take_bytes(&r, int(take_le(&r, 4)))
	if !r.ok {
		return "", ""
	}
	nul := strings.index_byte(string(digest_field), 0)
	if nul <= 0 {
		return "", ""
	}
	digest = strings.concatenate({string(digest_field[:nul]), to_hex(digest_field[nul + 1:])}, allocator)
	path = strings.clone(until_nul_text(path_field), allocator)
	return
}

@(private = "file")
until_nul_text :: proc(data: []u8) -> string {
	text := string(data)
	if nul := strings.index_byte(text, 0); nul >= 0 {
		return text[:nul]
	}
	return text
}

@(private = "file")
all_zero_bytes :: proc(data: []u8) -> bool {
	for b in data {
		if b != 0 {
			return false
		}
	}
	return true
}

// Reads what the logs of what was measured after boot say, from the
// records the quote covers in registers that replayed: `used` of each
// register's, counting from the first.
@(private)
read_runtime_logs :: proc(boot: ^Boot, records: []Systemd_Record, entries: []Ima_Entry, used: [PCR_COUNT]int) {
	seen: [PCR_COUNT]int
	covered :: proc(boot: ^Boot, seen: ^[PCR_COUNT]int, used: [PCR_COUNT]int, pcr: u32) -> bool {
		seen[pcr] += 1
		return boot.replayed & (1 << pcr) != 0 && seen[pcr] <= used[pcr]
	}
	if systemd, given := &boot.systemd.?; given && systemd.problem == "" {
		measurements := make([dynamic]Systemd_Measurement)
		for record in records {
			if !covered(boot, &seen, used, record.pcr) {
				continue
			}
			systemd.used += 1
			digest: Digest
			hash.hash_string_to_buffer(.SHA256, record.text, digest[:])
			if digest == record.sha256 {
				append(&measurements, Systemd_Measurement{record.pcr, record.type, record.text})
			}
		}
		systemd.measurements = measurements[:]
	}
	if ima, given := &boot.ima.?; given && ima.problem == "" {
		files := make([dynamic]Ima_File)
		for entry in entries {
			if !covered(boot, &seen, used, entry.pcr) {
				continue
			}
			ima.used += 1
			if entry.violation {
				ima.violations += 1
			} else {
				append(&files, Ima_File{entry.template, entry.digest, entry.path})
			}
		}
		ima.files = files[:]
	}
}

// Writes `"systemd":...` for a verdict: null if the log was not given.
write_systemd_log :: proc(b: ^strings.Builder, log: Maybe(Systemd_Log)) {
	strings.write_string(b, `"systemd":`)
	systemd, given := log.?
	switch {
	case !given:
		strings.write_string(b, "null")
	case systemd.problem != "":
		strings.write_string(b, `{"problem":`)
		write_json_string(b, transmute([]u8)systemd.problem)
		strings.write_byte(b, '}')
	case:
		fmt.sbprintf(b, `{{"records":%d,"used":%d,"measurements":[`, systemd.records, systemd.used)
		for measurement, i in systemd.measurements {
			fmt.sbprintf(b, `%s{{"register":%d,"type":`, "," if i > 0 else "", measurement.register)
			if measurement.type == "" {
				strings.write_string(b, "null")
			} else {
				write_json_string(b, transmute([]u8)measurement.type)
			}
			strings.write_string(b, `,"text":`)
			write_json_string(b, transmute([]u8)measurement.text)
			strings.write_byte(b, '}')
		}
		strings.write_string(b, "]}")
	}
}

// Writes `"ima":...` for a verdict: null if the log was not given.
write_ima_log :: proc(b: ^strings.Builder, log: Maybe(Ima_Log)) {
	strings.write_string(b, `"ima":`)
	ima, given := log.?
	switch {
	case !given:
		strings.write_string(b, "null")
	case ima.problem != "":
		strings.write_string(b, `{"problem":`)
		write_json_string(b, transmute([]u8)ima.problem)
		strings.write_byte(b, '}')
	case:
		fmt.sbprintf(b, `{{"entries":%d,"used":%d,"violations":%d,"files":[`, ima.entries, ima.used, ima.violations)
		for file, i in ima.files {
			strings.write_string(b, `{"template":` if i == 0 else `,{"template":`)
			write_json_string(b, transmute([]u8)file.template)
			strings.write_string(b, `,"digest":`)
			write_json_string(b, transmute([]u8)file.digest)
			strings.write_string(b, `,"path":`)
			write_json_string(b, transmute([]u8)file.path)
			strings.write_byte(b, '}')
		}
		strings.write_string(b, "]}")
	}
}
