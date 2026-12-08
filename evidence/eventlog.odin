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
import "core:unicode/utf16"

// Version 2 names the log a piece is of.
EVENT_LOG_VERSION :: 2

// The most lacd hands out of the firmware's log, and the most a receiver
// reads; see MAX_LOG_SIZE for the others.
MAX_EVENT_LOG :: 1 << 20

// How much of the log one reply carries: in hex, with the rest of the reply,
// it stays below the 64 KiB a reply can be.
EVENT_LOG_PIECE :: 30000

// Event types, from the TCG PC Client Platform Firmware Profile.
EV_NO_ACTION :: 0x00000003
EV_SEPARATOR :: 0x00000004
EV_EVENT_TAG :: 0x00000006
EV_IPL :: 0x0000000d
EV_EFI_VARIABLE_DRIVER_CONFIG :: 0x80000001
EV_EFI_BOOT_SERVICES_APPLICATION :: 0x80000003
EV_EFI_VARIABLE_AUTHORITY :: 0x800000e0

// Variable GUIDs, in the byte order they have in memory.
EFI_GLOBAL_VARIABLE :: [16]u8{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
EFI_IMAGE_SECURITY_DATABASE :: [16]u8{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}

// The tag of Linux's EFI stub's measurement of its load options, which are
// its command line, in an EV_EVENT_TAG event.
LOAD_OPTIONS_EVENT_TAG_ID :: 0x8f3b22ed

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
		extend_register(&replay.values[event.pcr], event.sha256)
		replay.touched |= 1 << event.pcr
	}
	return replay, ""
}

// What a register holding `value` holds once extended with `digest`.
@(private)
extend_register :: proc(value: ^Digest, digest: Digest) {
	digest := digest
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	hash.update(&ctx, value[:])
	hash.update(&ctx, digest[:])
	hash.final(&ctx, value[:])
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

// A kernel command line as one of the boot's stages measured it.
Kernel_Cmdline :: struct {
	register: u32,
	// Who measured it: "grub"; "systemd-boot"; "systemd-stub", the command
	// line the stub was given by the loader; "uki", the one built into a
	// unified kernel image; "linux", the kernel's own EFI stub.
	source:   string,
	text:     string,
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
	// Every command line measured, in the order it was, and the last of
	// them, which is the one the kernel was given. See read_cmdline.
	kernel_cmdlines:   []Kernel_Cmdline,
	kernel_cmdline:    Maybe(string),
	// From register 14: the digests of the variables shim measures there,
	// MokList among them, by name.
	shim_variables:    map[string]string,
	// From the logs of what was measured after boot, if they were given.
	systemd:           Maybe(Systemd_Log),
	ima:               Maybe(Ima_Log),
}

// Replays `log` against the quoted register values and reads what it says
// about the boot. `mask` and `values` are as in a quote: one bit per
// register covered, and their values, lowest register first. `cmdline` is
// the kernel command line as the machine says it is (/proc/cmdline); it is
// believed only where an event's digest is a digest of it.
//
// `systemd` and `ima` are the logs of what was measured after boot, if
// given; see runtime_logs.odin. Each register is extended with the
// firmware's events, then with systemd's records for it, then with IMA's,
// and replays if it comes out as quoted at any point after the firmware's:
// those logs grow, and may hold measurements made after the quote. What
// comes after that point is left out.
read_boot :: proc(
	log: []u8,
	mask: u32,
	values: []Digest,
	allocator := context.allocator,
	cmdline := "",
	systemd: Maybe(Runtime_Log) = nil,
	ima: Maybe(Runtime_Log) = nil,
) -> (
	boot: Boot,
) {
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

	// The measurements made after boot, in the order they extend each
	// register.
	later := make([dynamic]Runtime_Event, context.temp_allocator)
	systemd_records: []Systemd_Record
	if given, is_given := systemd.?; is_given {
		systemd_log := Systemd_Log {
			problem = given.problem,
		}
		if systemd_log.problem == "" {
			systemd_records, systemd_log.problem = parse_systemd_log(given.data)
		}
		for record in systemd_records {
			append(&later, record.event)
		}
		systemd_log.records = len(systemd_records)
		boot.systemd = systemd_log
	}
	ima_entries: []Ima_Entry
	if given, is_given := ima.?; is_given {
		ima_log := Ima_Log {
			problem = given.problem,
		}
		if ima_log.problem == "" {
			ima_entries, ima_log.problem = parse_ima_log(given.data)
		}
		for entry in ima_entries {
			append(&later, entry.event)
		}
		ima_log.entries = len(ima_entries)
		boot.ima = ima_log
	}
	touched := replay.touched
	for event in later {
		touched |= 1 << event.pcr
	}

	// How many of the later measurements of each register the quote
	// covers.
	used: [PCR_COUNT]int
	next := 0
	for index in 0 ..< u32(PCR_COUNT) {
		bit := u32(1) << index
		if mask & bit == 0 {
			// Not quoted, so nothing it says can be checked.
			if touched & bit != 0 {
				boot.unexplained |= bit
			}
			continue
		}
		if next >= len(values) {
			break
		}
		quoted := values[next]
		next += 1
		value := replay.values[index]
		covered := 0 if value == quoted else -1
		for i := 0; covered < 0 && i < len(later); i += 1 {
			if later[i].pcr != index {
				continue
			}
			extend_register(&value, later[i].sha256)
			used[index] += 1
			if value == quoted {
				covered = used[index]
			}
		}
		used[index] = max(covered, 0)
		if covered < 0 {
			boot.unexplained |= bit
		} else if replay.touched & bit != 0 || covered > 0 {
			boot.replayed |= bit
		}
	}
	read_runtime_logs(&boot, systemd_records, ima_entries, used)

	authorities := make([dynamic]Authority)
	applications := make([dynamic]Boot_Application)
	cmdlines := make([dynamic]Kernel_Cmdline)
	// Whether systemd-stub has started, which it shows by measuring the
	// sections of its image into register 11; see read_cmdline.
	in_stub := false
	for &event in events {
		replayed := boot.replayed & (1 << event.pcr) != 0
		if replayed {
			read_cmdline(&boot, &cmdlines, event, cmdline, in_stub)
		}
		if event.pcr == 11 && event.type == EV_IPL {
			in_stub = true
		}
		if !replayed {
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
		case event.pcr == 14 && event.type == EV_IPL:
			// The digest is of the variable, which is not in the log.
			if name := until_nul(event.data); name != "" {
				boot.shim_variables[strings.clone(name)] = strings.clone(to_hex(event.sha256[:]))
			}
		}
	}
	boot.authorities = authorities[:]
	boot.boot_applications = applications[:]
	boot.kernel_cmdlines = cmdlines[:]
	if len(cmdlines) > 0 {
		boot.kernel_cmdline = cmdlines[len(cmdlines) - 1].text
	}
	return
}

// Adds the command line `event` measured, if it measured one. Each stage of
// the boot that measures one does it its own way:
//
// - GRUB, into register 8: an EV_IPL event whose data is "kernel_cmdline: "
//   and the line, and whose digest is of the line alone.
// - systemd-boot, into register 12 (and 8 in older versions), and
//   systemd-stub, when it uses the command line the loader gave it rather
//   than the one built into its image, into register 12: an EV_IPL event
//   whose data is the line in UTF-16, and whose digest is of that data.
//   They are told apart by when: systemd-stub measures its image's sections
//   into register 11 before it measures the command line.
// - systemd-stub, the command line built into a unified kernel image, into
//   register 11: an EV_IPL event named ".cmdline" whose digest is of the
//   section, which is not in the log.
// - Linux's EFI stub, into register 9: an EV_EVENT_TAG event tagged as its
//   load options, whose digest is of them, which are not in the log.
//
// The first two carry the text and are believed where the digest is of it;
// a command line that is not is counted in `mismatched`. The last two carry
// only a digest. For those the command line the machine says it was booted
// with, `claimed`, is reported if the digest is of it.
@(private = "file")
read_cmdline :: proc(boot: ^Boot, cmdlines: ^[dynamic]Kernel_Cmdline, event: Event, claimed: string, in_stub: bool) {
	add :: proc(cmdlines: ^[dynamic]Kernel_Cmdline, event: Event, source: string, text: string) {
		append(cmdlines, Kernel_Cmdline{event.pcr, source, strings.clone(text)})
	}
	switch {
	case event.pcr == 8 && event.type == EV_IPL:
		PREFIX :: "kernel_cmdline: "
		if described := until_nul(event.data); strings.has_prefix(described, PREFIX) {
			if digest_of(event, transmute([]u8)described[len(PREFIX):]) {
				add(cmdlines, event, "grub", described[len(PREFIX):])
			} else {
				boot.mismatched += 1
			}
		} else if text, is_text := utf16_text(event.data); is_text && digest_of(event, event.data) {
			// GRUB measures its commands here too, as ASCII, so text in
			// UTF-16 that does not match its digest is not taken for a
			// command line.
			add(cmdlines, event, "systemd-boot", text)
		}
	case event.pcr == 12 && event.type == EV_IPL:
		text, is_text := utf16_text(event.data)
		if !is_text {
			return
		}
		source := "systemd-stub" if in_stub else "systemd-boot"
		switch {
		case digest_of(event, event.data):
			add(cmdlines, event, source, text)
		case strings.has_suffix(text, " initrd"):
			// What systemd-stub measures of the credentials and system
			// extensions it passes on: the description names them, and
			// the digest is of what it made of them.
		case:
			boot.mismatched += 1
		}
	case event.pcr == 11 && event.type == EV_IPL:
		// The stub measures each section's name and then its contents,
		// both under the name.
		if name, is_text := utf16_text(event.data); is_text && name == ".cmdline" {
			if text, matched := matching_cmdline(event, claimed); matched {
				add(cmdlines, event, "uki", text)
			}
		}
	case event.pcr == 9 && event.type == EV_EVENT_TAG:
		r := Little_Reader{event.data, true}
		if take_le(&r, 4) == LOAD_OPTIONS_EVENT_TAG_ID && r.ok {
			if text, matched := matching_cmdline(event, claimed); matched {
				add(cmdlines, event, "linux", text)
			}
		}
	}
}

// `claimed` if the digest of `event` is of it, as one of the ways a command
// line is measured writes it: as it is or in UTF-16, and with or without a
// NUL or a newline at the end. /proc/cmdline shows what the kernel kept,
// which leaves out what the stage before it trimmed from the end; the
// variants cover that.
@(private = "file")
matching_cmdline :: proc(event: Event, claimed: string) -> (text: string, matched: bool) {
	candidates := [2]string{claimed, strings.trim_right(claimed, " \t\n")}
	SUFFIXES :: [?]string{"", "\x00", "\n", "\n\x00"}
	for candidate, i in candidates {
		if candidate == "" || (i > 0 && candidate == candidates[0]) {
			continue
		}
		for suffix in SUFFIXES {
			bytes := transmute([]u8)strings.concatenate({candidate, suffix}, context.temp_allocator)
			if digest_of(event, bytes) || digest_of(event, utf16_bytes(string(bytes))) {
				return candidate, true
			}
		}
	}
	return "", false
}

// UTF-16LE text that ends in a NUL, and has no other, as UTF-8.
@(private = "file")
utf16_text :: proc(data: []u8) -> (text: string, ok: bool) {
	if len(data) < 2 || len(data) % 2 != 0 || read_u16le(data[len(data) - 2:]) != 0 {
		return "", false
	}
	b := strings.builder_make()
	for i := 0; i + 2 < len(data); i += 2 {
		ch := rune(read_u16le(data[i:]))
		if ch == 0 {
			return "", false
		}
		if utf16.is_surrogate(ch) {
			if ch >= 0xdc00 || i + 4 >= len(data) {
				return "", false
			}
			low := rune(read_u16le(data[i + 2:]))
			if low < 0xdc00 || low > 0xdfff {
				return "", false
			}
			ch = utf16.decode_surrogate_pair(ch, low)
			i += 2
		}
		strings.write_rune(&b, ch)
	}
	return strings.to_string(b), true
}

// `text` in UTF-16LE.
@(private = "file")
utf16_bytes :: proc(text: string) -> []u8 {
	b := make([dynamic]u8, 0, 2 * len(text), context.temp_allocator)
	put :: proc(b: ^[dynamic]u8, unit: rune) {
		append(b, u8(unit), u8(unit >> 8))
	}
	for ch in text {
		if ch > 0xffff {
			high, low := utf16.encode_surrogate_pair(ch)
			put(&b, high)
			put(&b, low)
		} else {
			put(&b, ch)
		}
	}
	return b[:]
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
	strings.write_string(b, `,"kernel_cmdlines":[`)
	for cmdline, i in boot.kernel_cmdlines {
		fmt.sbprintf(b, `%s{{"register":%d,"source":"%s","text":`, "," if i > 0 else "", cmdline.register, cmdline.source)
		write_json_string(b, transmute([]u8)cmdline.text)
		strings.write_byte(b, '}')
	}
	strings.write_byte(b, ']')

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
	strings.write_string(b, "},")
	write_systemd_log(b, boot.systemd)
	strings.write_byte(b, ',')
	write_ima_log(b, boot.ima)
	strings.write_byte(b, '}')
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

// One piece of a log, as lacd sends it.
@(private = "file")
Event_Log_Piece :: struct {
	type:    string,
	version: int,
	log:     string,
	offset:  int,
	size:    int,
	sha256:  string,
	data:    string,
}

// Writes the reply carrying the piece of `log`, named `which`, that starts
// at `offset`. `size` and `sha256` are those of the log as lacd has it now;
// a log that grows only ever grows at its end, so a later piece's size is
// never smaller and the log as it was is the start of the log as it is.
write_event_log_piece :: proc(b: ^strings.Builder, which: Measurement_Log, log: []u8, digest: Digest, offset: int) -> bool {
	if offset < 0 || offset > len(log) {
		return false
	}
	digest := digest
	end := min(offset + EVENT_LOG_PIECE, len(log))
	fmt.sbprintf(
		b,
		`{{"type":"event_log","version":%d,"log":"%s","offset":%d,"size":%d,"sha256":"%s","data":"%s"}}`,
		EVENT_LOG_VERSION, LOG_NAMES[which], offset, len(log), to_hex(digest[:]), to_hex(log[offset:end]),
	)
	strings.write_byte(b, '\n')
	return true
}

// Puts the logs back together from the pieces lacd sent, one per line, each
// log's in order; the pieces of different logs may be mixed. A log's pieces
// must cover it up to the size the last of them names, and it must hash to
// what that piece says it does. A log with no pieces is nil, and its problem
// "". `problem` is set if a piece cannot be read at all.
assemble_event_logs :: proc(
	text: string,
	allocator := context.allocator,
) -> (
	logs: [Measurement_Log][]u8,
	problems: [Measurement_Log]string,
	problem: string,
) {
	text := text
	buffers: [Measurement_Log][dynamic]u8
	last: [Measurement_Log]Event_Log_Piece
	for line in strings.split_lines_iterator(&text) {
		if line == "" {
			continue
		}
		piece: Event_Log_Piece
		if json.unmarshal_string(line, &piece, allocator = context.temp_allocator) != nil ||
		   piece.type != "event_log" {
			problem = "malformed"
			return
		}
		if piece.version != EVENT_LOG_VERSION {
			problem = "unsupported version"
			return
		}
		which, known := log_by_name(piece.log)
		if !known {
			problem = "malformed"
			return
		}
		if problems[which] != "" {
			continue
		}
		buffer := &buffers[which]
		first := buffer^ == nil
		length := len(piece.data) / 2
		switch {
		case piece.size <= 0 || piece.size > MAX_LOG_SIZE[which]:
			problems[which] = "too large" if piece.size > 0 else "malformed"
		case !first && piece.size < last[which].size:
			problems[which] = "pieces of different logs"
		case piece.offset != len(buffer) || length > piece.size - len(buffer):
			problems[which] = "pieces missing or out of order"
		}
		if problems[which] != "" {
			continue
		}
		if first {
			buffer^ = make([dynamic]u8, 0, piece.size, allocator)
		}
		start := len(buffer)
		resize(buffer, start + length)
		if !from_hex(piece.data, buffer[start:]) {
			problems[which] = "malformed"
			continue
		}
		last[which] = piece
	}
	for which in Measurement_Log {
		if buffers[which] == nil || problems[which] != "" {
			delete(buffers[which])
			continue
		}
		if len(buffers[which]) != last[which].size {
			problems[which] = "pieces missing or out of order"
			delete(buffers[which])
			continue
		}
		digest: Digest
		hash.hash_bytes_to_buffer(.SHA256, buffers[which][:], digest[:])
		if to_hex(digest[:]) != last[which].sha256 {
			problems[which] = "does not match its digest"
			delete(buffers[which])
			continue
		}
		logs[which] = buffers[which][:]
	}
	return
}
