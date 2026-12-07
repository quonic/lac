// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// The TPM event log: the firmware's list of everything it, the boot loader
// and the kernel's stub extended into the platform configuration registers,
// with each digest and what it was a digest of. A quote vouches only for the
// final register values. Replaying the log, extending a register with each
// digest in turn, shows which entries add up to those values; for a register
// whose replay comes out as quoted, every digest is one that was measured.
//
// The log is not signed and needs no signature: a digest that was changed,
// added or left out makes its register come out differently. What an entry
// says besides its digest is not covered by the replay, though. It is
// believed only where the digest is a digest of it, as for the Secure Boot
// variables; elsewhere, as for the programs the firmware started, the digest
// is the evidence and the rest is a description. Facts are taken only from
// registers that replayed.
//
// The format is the "crypto agile" one of the TCG PC Client Platform
// Firmware Profile: one header in the old SHA-1 format, then events that
// carry one digest per hash algorithm the TPM has active. Little-endian
// throughout, unlike the TPM's own structures.

import "core:crypto/hash"
import "core:encoding/json"
import "core:fmt"
import "core:strings"

EVENT_LOG_VERSION :: 1

// The most lacd hands out, and the most a receiver reads.
MAX_EVENT_LOG :: 1 << 20

// How much of the log one reply carries: in hex, with the rest of the reply,
// it stays below the 64 KiB a reply can be.
EVENT_LOG_PIECE :: 30000

// Event types, from the TCG PC Client Platform Firmware Profile.
EV_NO_ACTION :: 0x00000003
EV_SEPARATOR :: 0x00000004
EV_IPL :: 0x0000000d
EV_EFI_VARIABLE_DRIVER_CONFIG :: 0x80000001
EV_EFI_BOOT_SERVICES_APPLICATION :: 0x80000003
EV_EFI_VARIABLE_AUTHORITY :: 0x800000e0

// Variable GUIDs, in the byte order they have in memory.
EFI_GLOBAL_VARIABLE :: [16]u8{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
EFI_IMAGE_SECURITY_DATABASE :: [16]u8{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}

@(private = "file")
SPEC_ID_SIGNATURE :: "Spec ID Event03\x00"
@(private = "file")
STARTUP_LOCALITY_SIGNATURE :: "StartupLocality\x00"
@(private = "file")
MAX_ALGORITHMS :: 16

// The registers that start out as all ones rather than all zeros.
@(private = "file")
RESETTABLE_FIRST :: 17
@(private = "file")
RESETTABLE_LAST :: 22

Event :: struct {
	pcr:        u32,
	type:       u32,
	has_sha256: bool,
	sha256:     Digest,
	data:       []u8,
}

// Splits a log into its events; the events' data are views into `log`.
parse_event_log :: proc(log: []u8, allocator := context.allocator) -> (events: []Event, problem: string) {
	r := Little_Reader{log, true}

	// The header, in the old format: register, type, a SHA-1 digest, data.
	take_le(&r, 4)
	header_type := take_le(&r, 4)
	take_bytes(&r, 20)
	header := take_bytes(&r, int(take_le(&r, 4)))
	if !r.ok || header_type != EV_NO_ACTION || len(header) < len(SPEC_ID_SIGNATURE) ||
	   string(header[:len(SPEC_ID_SIGNATURE)]) != SPEC_ID_SIGNATURE {
		return nil, "not a crypto-agile event log"
	}

	// Which digests each event carries, and how long each is.
	spec := Little_Reader{header[len(SPEC_ID_SIGNATURE):], true}
	take_bytes(&spec, 4 + 4) // platform class, version, errata, word size
	count := int(take_le(&spec, 4))
	if !spec.ok || count < 1 || count > MAX_ALGORITHMS {
		return nil, "malformed header"
	}
	algorithms: [MAX_ALGORITHMS][2]u16
	has_sha256 := false
	for i in 0 ..< count {
		algorithms[i] = {u16(take_le(&spec, 2)), u16(take_le(&spec, 2))}
		has_sha256 ||= algorithms[i][0] == TPM_ALG_SHA256 && algorithms[i][1] == DIGEST_SIZE
	}
	if !spec.ok {
		return nil, "malformed header"
	}
	if !has_sha256 {
		return nil, "no SHA-256 digests"
	}

	list := make([dynamic]Event, allocator)
	for len(r.data) > 0 {
		// What follows the last event in some firmware's copy of the log.
		if all_zero(r.data) {
			break
		}
		event: Event
		event.pcr = u32(take_le(&r, 4))
		event.type = u32(take_le(&r, 4))
		digests := int(take_le(&r, 4))
		if !r.ok || event.pcr >= PCR_COUNT || digests > count {
			return nil, "malformed event"
		}
		for _ in 0 ..< digests {
			algorithm := u16(take_le(&r, 2))
			size := -1
			for i in 0 ..< count {
				if algorithms[i][0] == algorithm {
					size = int(algorithms[i][1])
				}
			}
			if size < 0 {
				return nil, "malformed event"
			}
			digest := take_bytes(&r, size)
			if algorithm == TPM_ALG_SHA256 && len(digest) == DIGEST_SIZE {
				copy(event.sha256[:], digest)
				event.has_sha256 = true
			}
		}
		event.data = take_bytes(&r, int(take_le(&r, 4)))
		if !r.ok {
			return nil, "malformed event"
		}
		append(&list, event)
	}
	return list[:], ""
}

Replay :: struct {
	values:  [PCR_COUNT]Digest,
	// The registers the log extends, one bit each.
	touched: u32,
}

// The register values the log adds up to.
replay_event_log :: proc(events: []Event) -> (replay: Replay, problem: string) {
	for index in RESETTABLE_FIRST ..= RESETTABLE_LAST {
		replay.values[index] = 0xff
	}
	for &event in events {
		if event.type == EV_NO_ACTION {
			// The locality the TPM was started from is where register 0
			// starts; it is stated, not measured.
			data := event.data
			if event.pcr == 0 && len(data) > len(STARTUP_LOCALITY_SIGNATURE) &&
			   string(data[:len(STARTUP_LOCALITY_SIGNATURE)]) == STARTUP_LOCALITY_SIGNATURE {
				replay.values[0] = {}
				replay.values[0][DIGEST_SIZE - 1] = data[len(STARTUP_LOCALITY_SIGNATURE)]
			}
			continue
		}
		if !event.has_sha256 {
			return {}, "an event has no SHA-256 digest"
		}
		ctx: hash.Context
		hash.init(&ctx, .SHA256)
		hash.update(&ctx, replay.values[event.pcr][:])
		hash.update(&ctx, event.sha256[:])
		hash.final(&ctx, replay.values[event.pcr][:])
		replay.touched |= 1 << event.pcr
	}
	return replay, ""
}

// A key that vouched for something loaded at boot, and the variable it was
// found in: "db", "Shim" for the key built into shim, "MokList", and so on.
// The key is named as in signature_list_entries; data that is not a
// certificate, such as shim's "SbatLevel", is "data:<its SHA-256>".
Authority :: struct {
	variable: string,
	key:      string,
}

// A program the firmware started: the Authenticode digest it was measured
// by, and where the firmware says it was loaded from. The path is not part
// of what was measured, so the log can say anything there; it is for people
// to read, and only the digest is evidence.
Boot_Application :: struct {
	digest:       string,
	claimed_path: string,
}

// What the event log says about the boot, as far as its registers replayed.
Boot :: struct {
	// Set if the log could not be read at all; nothing else is then.
	problem:           string,
	events:            int,
	// Events of a kind read below, in a register that replayed, whose data
	// is not what their digest is a digest of. They are left out.
	mismatched:        int,
	// Registers whose replay comes out as quoted, and with at least one
	// event; and registers whose replay does not. A register the log does
	// not extend and that is still at its starting value is in neither.
	replayed:          u32,
	unexplained:       u32,
	// From register 7: the Secure Boot state and its lists as measured.
	secure_boot:       Maybe(bool),
	pk:                Maybe([]string),
	kek:               Maybe([]string),
	db:                Maybe([]string),
	dbx:               Maybe([]string),
	authorities:       []Authority,
	// From register 4.
	boot_applications: []Boot_Application,
	// From register 8, where GRUB measures it.
	kernel_cmdline:    Maybe(string),
	// From register 14: the digests of the variables shim measures there,
	// MokList among them, by name.
	shim_variables:    map[string]string,
}

// Replays `log` against the quoted register values and reads what it says
// about the boot. `mask` and `values` are as in a quote: one bit per
// register covered, and their values, lowest register first.
read_boot :: proc(log: []u8, mask: u32, values: []Digest, allocator := context.allocator) -> (boot: Boot) {
	context.allocator = allocator

	events, problem := parse_event_log(log)
	if problem != "" {
		boot.problem = problem
		return
	}
	replay: Replay
	if replay, problem = replay_event_log(events); problem != "" {
		boot.problem = problem
		return
	}
	boot.events = len(events)

	next := 0
	for index in 0 ..< u32(PCR_COUNT) {
		bit := u32(1) << index
		if mask & bit == 0 {
			// Not quoted, so nothing it says can be checked.
			if replay.touched & bit != 0 {
				boot.unexplained |= bit
			}
			continue
		}
		if next >= len(values) {
			break
		}
		if replay.values[index] != values[next] {
			boot.unexplained |= bit
		} else if replay.touched & bit != 0 {
			boot.replayed |= bit
		}
		next += 1
	}

	authorities := make([dynamic]Authority)
	applications := make([dynamic]Boot_Application)
	for &event in events {
		if boot.replayed & (1 << event.pcr) == 0 {
			continue
		}
		switch {
		case event.pcr == 7 && event.type == EV_EFI_VARIABLE_DRIVER_CONFIG:
			guid, name, data, ok := variable_data(event.data)
			if !ok {
				continue
			}
			// The digest is of the whole UEFI_VARIABLE_DATA, or on some
			// older firmware of the value alone.
			if !digest_of(event, event.data) && !digest_of(event, data) {
				boot.mismatched += 1
				continue
			}
			switch {
			case guid == EFI_GLOBAL_VARIABLE && name == "SecureBoot" && len(data) >= 1:
				boot.secure_boot = data[0] == 1
			case guid == EFI_GLOBAL_VARIABLE && name == "PK":
				boot.pk = signature_list_entries(data)
			case guid == EFI_GLOBAL_VARIABLE && name == "KEK":
				boot.kek = signature_list_entries(data)
			case guid == EFI_IMAGE_SECURITY_DATABASE && name == "db":
				boot.db = signature_list_entries(data)
			case guid == EFI_IMAGE_SECURITY_DATABASE && name == "dbx":
				boot.dbx = signature_list_entries(data)
			}
		case event.pcr == 7 && event.type == EV_EFI_VARIABLE_AUTHORITY:
			_, name, data, ok := variable_data(event.data)
			if !ok {
				continue
			}
			if !digest_of(event, event.data) {
				boot.mismatched += 1
				continue
			}
			append(&authorities, Authority{name, authority_key(data)})
		case event.pcr == 4 && event.type == EV_EFI_BOOT_SERVICES_APPLICATION:
			// The digest is of the program, which is not in the log.
			append(&applications, Boot_Application{strings.clone(to_hex(event.sha256[:])), image_path(event.data)})
		case event.pcr == 8 && event.type == EV_IPL:
			// GRUB describes the command line as "kernel_cmdline: " and
			// the line, and measures the line alone.
			PREFIX :: "kernel_cmdline: "
			text := until_nul(event.data)
			if !strings.has_prefix(text, PREFIX) {
				continue
			}
			cmdline := text[len(PREFIX):]
			if !digest_of(event, transmute([]u8)cmdline) {
				boot.mismatched += 1
				continue
			}
			boot.kernel_cmdline = cmdline
		case event.pcr == 14 && event.type == EV_IPL:
			// The digest is of the variable, which is not in the log.
			if name := until_nul(event.data); name != "" {
				boot.shim_variables[strings.clone(name)] = strings.clone(to_hex(event.sha256[:]))
			}
		}
	}
	boot.authorities = authorities[:]
	boot.boot_applications = applications[:]
	return
}

// Writes `"boot":{...}` for a verdict.
write_boot :: proc(b: ^strings.Builder, boot: Boot) {
	strings.write_string(b, `"boot":{`)
	if boot.problem != "" {
		strings.write_string(b, `"problem":`)
		write_json_string(b, transmute([]u8)boot.problem)
		strings.write_byte(b, '}')
		return
	}
	fmt.sbprintf(b, `"events":%d,"mismatched":%d,"replayed":`, boot.events, boot.mismatched)
	write_register_list(b, boot.replayed)
	strings.write_string(b, `,"unexplained":`)
	write_register_list(b, boot.unexplained)

	strings.write_string(b, `,"secure_boot":`)
	if secure_boot, known := boot.secure_boot.?; known {
		strings.write_string(b, "true" if secure_boot else "false")
	} else {
		strings.write_string(b, "null")
	}
	lists := [?]struct {
		name:  string,
		value: Maybe([]string),
	}{{"pk", boot.pk}, {"kek", boot.kek}, {"db", boot.db}, {"dbx", boot.dbx}}
	for list in lists {
		fmt.sbprintf(b, `,"%s":`, list.name)
		entries, present := list.value.?
		write_json_strings(b, entries, present)
	}

	strings.write_string(b, `,"authorities":[`)
	for authority, i in boot.authorities {
		strings.write_string(b, `{"variable":` if i == 0 else `,{"variable":`)
		write_json_string(b, transmute([]u8)authority.variable)
		strings.write_string(b, `,"key":`)
		write_json_string(b, transmute([]u8)authority.key)
		strings.write_byte(b, '}')
	}
	strings.write_string(b, `],"boot_applications":[`)
	for application, i in boot.boot_applications {
		fmt.sbprintf(b, `%s{{"digest":"%s","claimed_path":`, "," if i > 0 else "", application.digest)
		if application.claimed_path == "" {
			strings.write_string(b, "null")
		} else {
			write_json_string(b, transmute([]u8)application.claimed_path)
		}
		strings.write_byte(b, '}')
	}
	strings.write_string(b, `],"kernel_cmdline":`)
	if cmdline, known := boot.kernel_cmdline.?; known {
		write_json_string(b, transmute([]u8)cmdline)
	} else {
		strings.write_string(b, "null")
	}

	// In a fixed order, so that the same log gives the same verdict.
	names := make([dynamic]string, context.temp_allocator)
	for name in boot.shim_variables {
		append(&names, name)
	}
	for i in 1 ..< len(names) {
		for j := i; j > 0 && names[j] < names[j - 1]; j -= 1 {
			names[j], names[j - 1] = names[j - 1], names[j]
		}
	}
	strings.write_string(b, `,"shim_variables":{`)
	for name, i in names {
		if i > 0 {
			strings.write_byte(b, ',')
		}
		write_json_string(b, transmute([]u8)name)
		fmt.sbprintf(b, `:"%s"`, boot.shim_variables[name])
	}
	strings.write_string(b, "}}")
}

@(private = "file")
write_register_list :: proc(b: ^strings.Builder, mask: u32) {
	strings.write_byte(b, '[')
	first := true
	for index in 0 ..< uint(32) {
		if mask >> index & 1 != 0 {
			fmt.sbprintf(b, "%s%d", "" if first else ",", index)
			first = false
		}
	}
	strings.write_byte(b, ']')
}

// The parts of a UEFI_VARIABLE_DATA, which is how the firmware measures a
// variable: its GUID, its name (in UTF-16, given here as ASCII with '?' for
// anything else) and its value.
@(private = "file")
variable_data :: proc(data: []u8) -> (guid: [16]u8, name: string, value: []u8, ok: bool) {
	r := Little_Reader{data, true}
	copy(guid[:], take_bytes(&r, 16))
	name_length := take_le(&r, 8)
	value_length := take_le(&r, 8)
	if !r.ok || name_length > u64(len(r.data)) || value_length > u64(len(r.data)) {
		return
	}
	name = utf16_to_ascii(take_bytes(&r, int(name_length) * 2))
	value = take_bytes(&r, int(value_length))
	ok = r.ok
	return
}

@(private = "file")
authority_key :: proc(data: []u8) -> string {
	// A certificate on its own, or after the owner GUID of an
	// EFI_SIGNATURE_DATA, which is how the firmware measures a key from db.
	is_certificate :: proc(data: []u8) -> bool {
		return len(data) > 4 && data[0] == 0x30 && data[1] == 0x82
	}
	if is_certificate(data) {
		return certificate_name(data)
	}
	if len(data) > 16 && is_certificate(data[16:]) {
		return certificate_name(data[16:])
	}
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, data, digest[:])
	return strings.concatenate({"data:", to_hex(digest[:])})
}

// The file a UEFI_IMAGE_LOAD_EVENT says the program came from: the file
// path nodes of its device path, joined. "" if it has none.
@(private = "file")
image_path :: proc(data: []u8) -> string {
	MEDIA_DEVICE_PATH :: 0x04
	MEDIA_FILEPATH :: 0x04
	END_OF_PATH :: 0x7f

	r := Little_Reader{data, true}
	take_bytes(&r, 3 * 8) // where it was loaded, its length, its link address
	path := Little_Reader{take_bytes(&r, int(take_le(&r, 8))), true}
	if !r.ok || !path.ok {
		return ""
	}
	b := strings.builder_make()
	for len(path.data) >= 4 {
		type := path.data[0]
		subtype := path.data[1]
		length := int(read_u16le(path.data[2:]))
		if type == END_OF_PATH || length < 4 || length > len(path.data) {
			break
		}
		if type == MEDIA_DEVICE_PATH && subtype == MEDIA_FILEPATH {
			strings.write_string(&b, utf16_to_ascii(path.data[4:length]))
		}
		path.data = path.data[length:]
	}
	return strings.to_string(b)
}

// UTF-16LE text as ASCII, with '?' for anything outside it; up to the first
// NUL.
@(private = "file")
utf16_to_ascii :: proc(data: []u8) -> string {
	b := strings.builder_make()
	for i := 0; i + 1 < len(data); i += 2 {
		ch := read_u16le(data[i:])
		if ch == 0 {
			break
		}
		strings.write_byte(&b, u8(ch) if ch < 0x80 else '?')
	}
	return strings.to_string(b)
}

@(private = "file")
digest_of :: proc(event: Event, data: []u8) -> bool {
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, data, digest[:])
	return digest == event.sha256
}

@(private = "file")
until_nul :: proc(data: []u8) -> string {
	text := string(data)
	if nul := strings.index_byte(text, 0); nul >= 0 {
		return text[:nul]
	}
	return text
}

@(private = "file")
all_zero :: proc(data: []u8) -> bool {
	for b in data {
		if b != 0 {
			return false
		}
	}
	return true
}

@(private)
Little_Reader :: struct {
	data: []u8,
	ok:   bool,
}

@(private)
take_bytes :: proc(r: ^Little_Reader, n: int) -> []u8 {
	if !r.ok || n < 0 || n > len(r.data) {
		r.ok = false
		return nil
	}
	bytes := r.data[:n]
	r.data = r.data[n:]
	return bytes
}

@(private)
take_le :: proc(r: ^Little_Reader, size: int) -> (value: u64) {
	bytes := take_bytes(r, size)
	for i := len(bytes) - 1; i >= 0; i -= 1 {
		value = value << 8 | u64(bytes[i])
	}
	return
}

// One piece of the log, as lacd sends it.
@(private = "file")
Event_Log_Piece :: struct {
	type:    string,
	version: int,
	offset:  int,
	size:    int,
	sha256:  string,
	data:    string,
}

// Writes the reply carrying the piece of `log` that starts at `offset`.
write_event_log_piece :: proc(b: ^strings.Builder, log: []u8, digest: Digest, offset: int) -> bool {
	if offset < 0 || offset > len(log) {
		return false
	}
	digest := digest
	end := min(offset + EVENT_LOG_PIECE, len(log))
	fmt.sbprintf(
		b,
		`{{"type":"event_log","version":%d,"offset":%d,"size":%d,"sha256":"%s","data":"%s"}}`,
		EVENT_LOG_VERSION, offset, len(log), to_hex(digest[:]), to_hex(log[offset:end]),
	)
	strings.write_byte(b, '\n')
	return true
}

// Puts the log back together from the pieces lacd sent, one per line, in
// order. The pieces must cover the whole log, which must hash to what they
// say it does.
assemble_event_log :: proc(text: string, allocator := context.allocator) -> (log: []u8, problem: string) {
	text := text
	buffer: []u8
	expected: string
	filled := 0
	for line in strings.split_lines_iterator(&text) {
		if line == "" {
			continue
		}
		piece: Event_Log_Piece
		if json.unmarshal_string(line, &piece, allocator = context.temp_allocator) != nil ||
		   piece.type != "event_log" {
			return nil, "malformed"
		}
		if piece.version != EVENT_LOG_VERSION {
			return nil, "unsupported version"
		}
		if buffer == nil {
			if piece.size <= 0 || piece.size > MAX_EVENT_LOG {
				return nil, "malformed"
			}
			buffer = make([]u8, piece.size, allocator)
			expected = piece.sha256
		}
		if piece.size != len(buffer) || piece.sha256 != expected {
			return nil, "pieces of different logs"
		}
		length := len(piece.data) / 2
		if piece.offset != filled || length > len(buffer) - filled ||
		   !from_hex(piece.data, buffer[filled:filled + length]) {
			return nil, "pieces missing or out of order"
		}
		filled += length
	}
	if buffer == nil || filled != len(buffer) {
		return nil, "pieces missing or out of order"
	}
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, buffer, digest[:])
	if to_hex(digest[:]) != expected {
		return nil, "does not match its digest"
	}
	return buffer, ""
}
