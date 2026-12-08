// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:crypto/hash"
import "core:strings"
import "core:testing"

// What SeaBIOS logs when QEMU boots with a software TPM, and the register
// values the guest read afterwards. Register 10 has values from the kernel's
// file measurement, which are not in this log.
@(private = "file")
SEABIOS_LOG :: #load("testdata/seabios.log")
@(private = "file")
SEABIOS_PCRS :: #load("testdata/seabios.pcrs", string)

@(private = "file")
ALL_REGISTERS :: u32(1) << PCR_COUNT - 1

@(private = "file")
seabios_values :: proc() -> []Digest {
	values := make([]Digest, PCR_COUNT, context.temp_allocator)
	text := SEABIOS_PCRS
	i := 0
	for line in strings.split_lines_iterator(&text) {
		assert(from_hex(line, values[i][:]))
		i += 1
	}
	assert(i == PCR_COUNT)
	return values
}

@(test)
the_seabios_log_replays :: proc(t: ^testing.T) {
	boot := read_boot(SEABIOS_LOG, ALL_REGISTERS, seabios_values(), context.temp_allocator)
	testing.expect_value(t, boot.problem, "")
	testing.expect(t, boot.events > 0)
	// SeaBIOS measures into the first eight.
	testing.expect_value(t, boot.replayed & 0xff, u32(0xff))
	testing.expect_value(t, boot.unexplained, u32(1) << 10)
	testing.expect_value(t, boot.mismatched, 0)
	_, known := boot.secure_boot.?
	testing.expect(t, !known)
}

@(test)
a_register_not_quoted_is_not_replayed :: proc(t: ^testing.T) {
	values := seabios_values()
	// Register 4 left out of the quote.
	mask := ALL_REGISTERS &~ (1 << 4)
	quoted := make([dynamic]Digest, context.temp_allocator)
	for index in 0 ..< PCR_COUNT {
		if index != 4 {
			append(&quoted, values[index])
		}
	}
	boot := read_boot(SEABIOS_LOG, mask, quoted[:], context.temp_allocator)
	testing.expect_value(t, boot.replayed & (1 << 4), u32(0))
	testing.expect(t, boot.unexplained & (1 << 4) != 0)
	testing.expect_value(t, boot.replayed & 0xef, u32(0xef))
}

@(test)
a_changed_digest_leaves_its_register_unexplained :: proc(t: ^testing.T) {
	log := make([]u8, len(SEABIOS_LOG), context.temp_allocator)
	copy(log, SEABIOS_LOG)
	events, problem := parse_event_log(log, context.temp_allocator)
	testing.expect_value(t, problem, "")
	// Change one byte of the SHA-256 digest of the first event in register 4.
	for &event in events {
		if event.pcr == 4 && event.type != EV_NO_ACTION {
			offset := find_digest(log, event.sha256)
			testing.expect(t, offset >= 0)
			log[offset] ~= 1
			break
		}
	}
	boot := read_boot(log, ALL_REGISTERS, seabios_values(), context.temp_allocator)
	testing.expect(t, boot.unexplained & (1 << 4) != 0)
	testing.expect_value(t, boot.replayed & (1 << 4), u32(0))
}

@(test)
every_cut_off_log_is_read_without_harm :: proc(t: ^testing.T) {
	whole := SEABIOS_LOG
	complete, _ := parse_event_log(whole, context.temp_allocator)
	for length in 0 ..< len(whole) {
		events, problem := parse_event_log(whole[:length], context.temp_allocator)
		testing.expect(t, problem != "" || len(events) < len(complete))
		read_boot(whole[:length], ALL_REGISTERS, seabios_values(), context.temp_allocator)
	}
}

@(test)
not_a_log_is_a_problem :: proc(t: ^testing.T) {
	boot := read_boot(transmute([]u8)string("hello"), ALL_REGISTERS, seabios_values(), context.temp_allocator)
	testing.expect_value(t, boot.problem, "not a crypto-agile event log")
	boot = read_boot(nil, ALL_REGISTERS, seabios_values(), context.temp_allocator)
	testing.expect(t, boot.problem != "")
}

// A log as a UEFI machine booting shim, GRUB and Linux would write it, with
// the values it replays to.
@(private = "file")
Uefi_Log :: struct {
	log:         [dynamic]u8,
	certificate: []u8,
	values:      []Digest,
	// Where each event starts in the log.
	starts:      [dynamic]int,
}

@(private = "file")
DB_CERTIFICATE := [?]u8{0x30, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5}
@(private = "file")
SHIM_CERTIFICATE := [?]u8{0x30, 0x82, 0x00, 0x03, 9, 8, 7}
@(private = "file")
SHIM_LOCK_GUID :: [16]u8{0x50, 0xab, 0x5d, 0x60, 0x46, 0xe0, 0x00, 0x43, 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23}
@(private = "file")
CMDLINE :: "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro"

@(private = "file")
make_uefi_log :: proc(locality: u8 = 0) -> (u: Uefi_Log) {
	u.log = make([dynamic]u8, context.temp_allocator)
	u.starts = make([dynamic]int, context.temp_allocator)
	u.certificate = DB_CERTIFICATE[:]
	add_header(&u.log)
	if locality != 0 {
		data := make([dynamic]u8, context.temp_allocator)
		append(&data, "StartupLocality\x00")
		append(&data, locality)
		add_event(&u, 0, EV_NO_ACTION, data[:], {})
	}
	add_event(&u, 0, 0x8, transmute([]u8)string("firmware"))

	secure_boot := variable(EFI_GLOBAL_VARIABLE, "SecureBoot", {1})
	add_event(&u, 7, EV_EFI_VARIABLE_DRIVER_CONFIG, secure_boot)
	db := variable(EFI_IMAGE_SECURITY_DATABASE, "db", signature_list(EFI_CERT_X509, DB_CERTIFICATE[:]))
	add_event(&u, 7, EV_EFI_VARIABLE_DRIVER_CONFIG, db)
	add_event(&u, 7, EV_SEPARATOR, {0, 0, 0, 0})

	owner_and_certificate := make([dynamic]u8, context.temp_allocator)
	append(&owner_and_certificate, ..make([]u8, 16, context.temp_allocator))
	append(&owner_and_certificate, ..DB_CERTIFICATE[:])
	add_event(&u, 7, EV_EFI_VARIABLE_AUTHORITY, variable(EFI_IMAGE_SECURITY_DATABASE, "db", owner_and_certificate[:]))
	add_event(&u, 7, EV_EFI_VARIABLE_AUTHORITY, variable(SHIM_LOCK_GUID, "Shim", SHIM_CERTIFICATE[:]))

	shim_digest: Digest = 0x11
	add_event(&u, 4, EV_EFI_BOOT_SERVICES_APPLICATION, image_load_event("\\EFI\\fedora\\shimx64.efi"), shim_digest)

	description := strings.concatenate({"kernel_cmdline: ", CMDLINE, "\x00"}, context.temp_allocator)
	cmdline_digest: Digest
	hash.hash_string_to_buffer(.SHA256, CMDLINE, cmdline_digest[:])
	add_event(&u, 8, EV_IPL, transmute([]u8)description, cmdline_digest)

	mok_digest: Digest = 0x22
	add_event(&u, 14, EV_IPL, transmute([]u8)string("MokList\x00"), mok_digest)
	finish_log(&u)
	return
}

// Sets the register values the log replays to.
@(private = "file")
finish_log :: proc(u: ^Uefi_Log) {
	events, problem := parse_event_log(u.log[:], context.temp_allocator)
	assert(problem == "")
	replay, _ := replay_event_log(events)
	u.values = make([]Digest, PCR_COUNT, context.temp_allocator)
	copy(u.values, replay.values[:])
}

// A log with only the firmware's first event, for the boot stages to add to.
@(private = "file")
start_log :: proc() -> (u: Uefi_Log) {
	u.log = make([dynamic]u8, context.temp_allocator)
	u.starts = make([dynamic]int, context.temp_allocator)
	add_header(&u.log)
	add_event(&u, 0, 0x8, transmute([]u8)string("firmware"))
	return
}

@(private = "file")
utf16z :: proc(text: string) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	for ch in text {
		assert(ch < 0x10000)
		append(&b, u8(ch), u8(ch >> 8))
	}
	append(&b, 0, 0)
	return b[:]
}

@(private = "file")
digest_of_text :: proc(text: string) -> (digest: Digest) {
	hash.hash_string_to_buffer(.SHA256, text, digest[:])
	return
}

// How systemd-boot and systemd-stub measure a command line they were given.
@(private = "file")
add_systemd_cmdline :: proc(u: ^Uefi_Log, pcr: u32, cmdline: string) {
	add_event(u, pcr, EV_IPL, utf16z(cmdline))
}

// How systemd-stub measures a section of its image: the name, then the
// contents, both described by the name.
@(private = "file")
add_uki_section :: proc(u: ^Uefi_Log, name: string, contents: string) {
	add_event(u, 11, EV_IPL, utf16z(name), digest_of_text(strings.concatenate({name, "\x00"}, context.temp_allocator)))
	add_event(u, 11, EV_IPL, utf16z(name), digest_of_text(contents))
}

// How Linux's EFI stub measures its load options, which a loader gives it in
// UTF-16.
@(private = "file")
add_linux_load_options :: proc(u: ^Uefi_Log, options: []u8) {
	description := "LOADED_IMAGE::LoadOptions\x00"
	data := make([dynamic]u8, context.temp_allocator)
	put_le(&data, LOAD_OPTIONS_EVENT_TAG_ID, 4)
	put_le(&data, u64(len(description)), 4)
	append(&data, description)
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, options, digest[:])
	add_event(u, 9, EV_EVENT_TAG, data[:], digest)
}

@(private = "file")
utf16 :: proc(text: string) -> []u8 {
	z := utf16z(text)
	return z[:len(z) - 2]
}

@(private = "file")
expect_cmdlines :: proc(t: ^testing.T, boot: Boot, expected: []Kernel_Cmdline, loc := #caller_location) {
	testing.expect_value(t, len(boot.kernel_cmdlines), len(expected), loc)
	for cmdline, i in boot.kernel_cmdlines {
		if i < len(expected) {
			testing.expect_value(t, cmdline, expected[i], loc)
		}
	}
	last, known := boot.kernel_cmdline.?
	testing.expect_value(t, known, len(expected) > 0, loc)
	if known && len(expected) > 0 {
		testing.expect_value(t, last, expected[len(expected) - 1].text, loc)
	}
}

@(private = "file")
LOADER_CMDLINE :: "initrd=\\EFI\\Linux\\initrd root=UUID=1234 rw quiet caf\u00e9"

@(test)
systemd_boot_measures_the_command_line_into_register_12 :: proc(t: ^testing.T) {
	u := start_log()
	add_event(&u, 4, EV_EFI_BOOT_SERVICES_APPLICATION, image_load_event("\\EFI\\systemd\\systemd-bootx64.efi"), Digest(0x31))
	add_event(&u, 4, EV_EFI_BOOT_SERVICES_APPLICATION, image_load_event("\\vmlinuz"), Digest(0x32))
	add_systemd_cmdline(&u, 12, LOADER_CMDLINE)
	add_linux_load_options(&u, utf16z(LOADER_CMDLINE))
	finish_log(&u)

	// Without the kernel's word for it, only what the log carries.
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
	testing.expect_value(t, boot.mismatched, 0)
	expect_cmdlines(t, boot, {{12, "systemd-boot", LOADER_CMDLINE}})

	// With it, also what the kernel's stub measured.
	boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = LOADER_CMDLINE)
	expect_cmdlines(t, boot, {{12, "systemd-boot", LOADER_CMDLINE}, {9, "linux", LOADER_CMDLINE}})

	b := strings.builder_make(context.temp_allocator)
	write_boot(&b, boot)
	testing.expect(
		t,
		strings.contains(
			strings.to_string(b),
			`"kernel_cmdline":"initrd=\u005cEFI\u005cLinux\u005cinitrd root=UUID=1234 rw quiet caf\u00c3\u00a9",` +
			`"kernel_cmdlines":[{"register":12,"source":"systemd-boot","text":"initrd=`,
		),
	)
}

@(test)
systemd_stub_measures_the_loader_command_line_into_register_12 :: proc(t: ^testing.T) {
	u := start_log()
	add_uki_section(&u, ".linux", "a kernel")
	add_uki_section(&u, ".initrd", "an initrd")
	add_systemd_cmdline(&u, 12, LOADER_CMDLINE)
	// What the stub measures of the credentials it passes on.
	add_event(&u, 12, EV_IPL, utf16z("Credentials initrd"), Digest(0x44))
	finish_log(&u)

	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 11 | 1 << 12))
	testing.expect_value(t, boot.mismatched, 0)
	expect_cmdlines(t, boot, {{12, "systemd-stub", LOADER_CMDLINE}})
}

@(private = "file")
UKI_CMDLINE :: "root=UUID=5678 ro quiet"

@(test)
a_uki_command_line_is_reported_if_its_digest_is_of_the_one_the_kernel_shows :: proc(t: ^testing.T) {
	// ukify ends the section with a newline, which the stub trims.
	for contents in ([]string{UKI_CMDLINE, UKI_CMDLINE + "\n", UKI_CMDLINE + "\x00"}) {
		u := start_log()
		add_uki_section(&u, ".linux", "a kernel")
		add_uki_section(&u, ".cmdline", contents)
		add_uki_section(&u, ".initrd", "an initrd")
		add_linux_load_options(&u, utf16z(UKI_CMDLINE))
		finish_log(&u)

		boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = UKI_CMDLINE)
		testing.expect_value(t, boot.mismatched, 0)
		expect_cmdlines(t, boot, {{11, "uki", UKI_CMDLINE}, {9, "linux", UKI_CMDLINE}})

		// The log has only digests, so nothing without the kernel's word.
		boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
		expect_cmdlines(t, boot, {})

		// Nor with a word that does not match them; that is no mismatch
		// in the log.
		boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = "root=UUID=5678 rw")
		expect_cmdlines(t, boot, {})
		testing.expect_value(t, boot.mismatched, 0)

		// Nor from a register that does not replay.
		u.values[11][0] ~= 1
		boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = UKI_CMDLINE)
		expect_cmdlines(t, boot, {{9, "linux", UKI_CMDLINE}})
	}
}

@(test)
grub_and_the_kernel_both_measure_a_command_line :: proc(t: ^testing.T) {
	u := make_uefi_log()
	add_linux_load_options(&u, utf16(CMDLINE))
	finish_log(&u)
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = CMDLINE)
	expect_cmdlines(t, boot, {{8, "grub", CMDLINE}, {9, "linux", CMDLINE}})
}

@(test)
a_command_line_that_does_not_match_its_digest_is_left_out :: proc(t: ^testing.T) {
	// systemd-boot's, with its digest of another line.
	u := start_log()
	add_event(&u, 12, EV_IPL, utf16z(LOADER_CMDLINE), digest_of_text("root=/dev/evil"))
	finish_log(&u)
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = LOADER_CMDLINE)
	testing.expect(t, boot.replayed & (1 << 12) != 0)
	testing.expect_value(t, boot.mismatched, 1)
	expect_cmdlines(t, boot, {})

	// GRUB's.
	u = start_log()
	add_event(&u, 8, EV_IPL, transmute([]u8)string("kernel_cmdline: " + CMDLINE + "\x00"), digest_of_text("root=/dev/evil"))
	finish_log(&u)
	boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, cmdline = CMDLINE)
	testing.expect_value(t, boot.mismatched, 1)
	expect_cmdlines(t, boot, {})
}

@(test)
what_a_uefi_log_says_is_read :: proc(t: ^testing.T) {
	u := make_uefi_log()
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
	testing.expect_value(t, boot.problem, "")
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 4 | 1 << 7 | 1 << 8 | 1 << 14))
	testing.expect_value(t, boot.unexplained, u32(0))
	testing.expect_value(t, boot.mismatched, 0)

	secure_boot, known := boot.secure_boot.?
	testing.expect(t, known && secure_boot)
	db, has_db := boot.db.?
	testing.expect(t, has_db && len(db) == 1)
	certificate := certificate_name(DB_CERTIFICATE[:], context.temp_allocator)
	if has_db && len(db) == 1 {
		testing.expect_value(t, db[0], certificate)
	}
	_, has_pk := boot.pk.?
	testing.expect(t, !has_pk)

	testing.expect_value(t, len(boot.authorities), 2)
	if len(boot.authorities) == 2 {
		testing.expect_value(t, boot.authorities[0].variable, "db")
		testing.expect_value(t, boot.authorities[0].key, certificate)
		testing.expect_value(t, boot.authorities[1].variable, "Shim")
		testing.expect_value(t, boot.authorities[1].key, certificate_name(SHIM_CERTIFICATE[:], context.temp_allocator))
	}

	testing.expect_value(t, len(boot.boot_applications), 1)
	if len(boot.boot_applications) == 1 {
		testing.expect_value(t, boot.boot_applications[0].claimed_path, "\\EFI\\fedora\\shimx64.efi")
		testing.expect_value(t, boot.boot_applications[0].digest, strings.repeat("11", 32, context.temp_allocator))
	}
	cmdline, has_cmdline := boot.kernel_cmdline.?
	testing.expect(t, has_cmdline)
	testing.expect_value(t, cmdline, CMDLINE)
	testing.expect_value(t, boot.shim_variables["MokList"], strings.repeat("22", 32, context.temp_allocator))

	b := strings.builder_make(context.temp_allocator)
	write_boot(&b, boot)
	verdict := strings.to_string(b)
	testing.expect(t, strings.contains(verdict, `"secure_boot":true`))
	testing.expect(t, strings.contains(verdict, `"replayed":[0,4,7,8,14]`))
	testing.expect(t, strings.contains(verdict, `"kernel_cmdline":"BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro"`))
	testing.expect(t, strings.contains(verdict, `"shim_variables":{"MokList":"2222`))
}

@(test)
data_that_does_not_match_its_digest_is_left_out :: proc(t: ^testing.T) {
	u := make_uefi_log()
	// The SecureBoot variable's value, in the second event, says 0 instead
	// of 1; its digest still says 1, so the register still replays.
	start := u.starts[1]
	assert(u.log[start + 4] == EV_EFI_VARIABLE_DRIVER_CONFIG & 0xff)
	value := len(u.log[:start]) + event_length(u.log[start:]) - 1
	assert(u.log[value] == 1)
	u.log[value] = 0

	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
	testing.expect(t, boot.replayed & (1 << 7) != 0)
	testing.expect_value(t, boot.mismatched, 1)
	_, known := boot.secure_boot.?
	testing.expect(t, !known)
}

@(test)
nothing_is_taken_from_a_register_that_does_not_replay :: proc(t: ^testing.T) {
	u := make_uefi_log()
	u.values[7][0] ~= 1
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
	testing.expect_value(t, boot.unexplained, u32(1 << 7))
	_, known := boot.secure_boot.?
	testing.expect(t, !known)
	testing.expect_value(t, len(boot.authorities), 0)
	_, has_cmdline := boot.kernel_cmdline.?
	testing.expect(t, has_cmdline)
}

@(test)
the_startup_locality_sets_where_register_0_starts :: proc(t: ^testing.T) {
	u := make_uefi_log(locality = 3)
	events, _ := parse_event_log(u.log[:], context.temp_allocator)
	replay, _ := replay_event_log(events)

	start: Digest
	start[DIGEST_SIZE - 1] = 3
	firmware: Digest
	hash.hash_string_to_buffer(.SHA256, "firmware", firmware[:])
	expected: Digest
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	hash.update(&ctx, start[:])
	hash.update(&ctx, firmware[:])
	hash.final(&ctx, expected[:])
	testing.expect_value(t, replay.values[0], expected)
}

@(private = "file")
pieces_of :: proc(which: Measurement_Log, log: []u8) -> []string {
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, log, digest[:])
	pieces := make([dynamic]string, context.temp_allocator)
	for offset := 0; offset < len(log); offset += EVENT_LOG_PIECE {
		b := strings.builder_make(context.temp_allocator)
		assert(write_event_log_piece(&b, which, log, digest, offset))
		append(&pieces, strings.to_string(b))
	}
	return pieces[:]
}

@(test)
pieces_put_the_log_back_together :: proc(t: ^testing.T) {
	log := make([]u8, 2 * EVENT_LOG_PIECE + 123, context.temp_allocator)
	for i in 0 ..< len(log) {
		log[i] = u8(i * 7)
	}
	pieces := pieces_of(.Firmware, log)
	testing.expect_value(t, len(pieces), 3)
	for piece in pieces {
		testing.expect(t, len(piece) < 65536)
	}

	assemble :: proc(pieces: ..string) -> (log: []u8, problem: string) {
		logs, problems, overall := assemble_event_logs(strings.concatenate(pieces, context.temp_allocator), context.temp_allocator)
		if overall != "" {
			return nil, overall
		}
		return logs[.Firmware], problems[.Firmware]
	}
	assembled, problem := assemble(..pieces)
	testing.expect_value(t, problem, "")
	testing.expect(t, string(assembled) == string(log))

	_, problem = assemble(pieces[0], pieces[2])
	testing.expect_value(t, problem, "pieces missing or out of order")
	_, problem = assemble(pieces[1], pieces[0], pieces[2])
	testing.expect_value(t, problem, "pieces missing or out of order")
	_, problem = assemble(pieces[0], pieces[1])
	testing.expect_value(t, problem, "pieces missing or out of order")
	_, problem = assemble()
	testing.expect_value(t, problem, "")

	// Data changed in transit.
	changed, _ := strings.replace(pieces[0], `"data":"00`, `"data":"01`, 1, context.temp_allocator)
	_, problem = assemble(changed, pieces[1], pieces[2])
	testing.expect_value(t, problem, "does not match its digest")

	_, problem = assemble("hello\n")
	testing.expect_value(t, problem, "malformed")

	b := strings.builder_make(context.temp_allocator)
	digest: Digest
	testing.expect(t, !write_event_log_piece(&b, .Firmware, log, digest, len(log) + 1))
}

@(test)
pieces_of_several_logs_are_told_apart :: proc(t: ^testing.T) {
	firmware := transmute([]u8)strings.repeat("f", EVENT_LOG_PIECE + 10, context.temp_allocator)
	systemd := transmute([]u8)strings.repeat("s", 100, context.temp_allocator)
	ima := transmute([]u8)strings.repeat("i", 3 * EVENT_LOG_PIECE, context.temp_allocator)
	f := pieces_of(.Firmware, firmware)
	s := pieces_of(.Systemd, systemd)
	i := pieces_of(.Ima, ima)

	all := strings.concatenate({i[0], f[0], s[0], i[1], f[1], i[2]}, context.temp_allocator)
	logs, problems, problem := assemble_event_logs(all, context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, problems, [Measurement_Log]string{})
	testing.expect(t, string(logs[.Firmware]) == string(firmware))
	testing.expect(t, string(logs[.Systemd]) == string(systemd))
	testing.expect(t, string(logs[.Ima]) == string(ima))

	// A missing piece of one leaves the others whole.
	logs, problems, problem = assemble_event_logs(strings.concatenate({f[0], f[1], i[0], i[2], s[0]}, context.temp_allocator), context.temp_allocator)
	testing.expect_value(t, problems[.Ima], "pieces missing or out of order")
	testing.expect(t, logs[.Ima] == nil)
	testing.expect(t, string(logs[.Firmware]) == string(firmware))
	testing.expect(t, string(logs[.Systemd]) == string(systemd))
}

@(test)
a_log_that_grew_between_pieces_is_put_together :: proc(t: ^testing.T) {
	before := transmute([]u8)strings.repeat("a", EVENT_LOG_PIECE + 10, context.temp_allocator)
	after := transmute([]u8)strings.concatenate({string(before), strings.repeat("b", EVENT_LOG_PIECE, context.temp_allocator)}, context.temp_allocator)
	early := pieces_of(.Ima, before)
	late := pieces_of(.Ima, after)

	// The first piece from before it grew, the rest from after.
	logs, problems, _ := assemble_event_logs(strings.concatenate({early[0], late[1], late[2]}, context.temp_allocator), context.temp_allocator)
	testing.expect_value(t, problems[.Ima], "")
	testing.expect(t, string(logs[.Ima]) == string(after))

	// But not the other way round.
	_, problems, _ = assemble_event_logs(strings.concatenate({late[0], early[1]}, context.temp_allocator), context.temp_allocator)
	testing.expect_value(t, problems[.Ima], "pieces of different logs")
}

@(private = "file")
put_le :: proc(b: ^[dynamic]u8, value: u64, size: int) {
	for i in 0 ..< size {
		append(b, u8(value >> (8 * uint(i))))
	}
}

// The header of a log with SHA-1 and SHA-256 digests.
@(private = "file")
add_header :: proc(log: ^[dynamic]u8) {
	spec := make([dynamic]u8, context.temp_allocator)
	append(&spec, "Spec ID Event03\x00")
	put_le(&spec, 0, 4)
	append(&spec, 0, 2, 0, 2) // version 2.0, errata 0, 64-bit
	put_le(&spec, 2, 4)
	put_le(&spec, 0x0004, 2)
	put_le(&spec, 20, 2)
	put_le(&spec, u64(TPM_ALG_SHA256), 2)
	put_le(&spec, 32, 2)
	append(&spec, 0)

	put_le(log, 0, 4)
	put_le(log, EV_NO_ACTION, 4)
	append(log, ..make([]u8, 20, context.temp_allocator))
	put_le(log, u64(len(spec)), 4)
	append(log, ..spec[:])
}

// Adds an event whose SHA-256 digest is `digest`, or that of its data.
@(private = "file")
add_event :: proc(u: ^Uefi_Log, pcr: u32, type: u32, data: []u8, digest: Maybe(Digest) = nil) {
	sha256, given := digest.?
	if !given {
		hash.hash_bytes_to_buffer(.SHA256, data, sha256[:])
	}
	append(&u.starts, len(u.log))
	put_le(&u.log, u64(pcr), 4)
	put_le(&u.log, u64(type), 4)
	put_le(&u.log, 2, 4)
	put_le(&u.log, 0x0004, 2)
	append(&u.log, ..make([]u8, 20, context.temp_allocator))
	put_le(&u.log, u64(TPM_ALG_SHA256), 2)
	append(&u.log, ..sha256[:])
	put_le(&u.log, u64(len(data)), 4)
	append(&u.log, ..data)
}

// The length of the event that starts `data`, as add_event writes it.
@(private = "file")
event_length :: proc(data: []u8) -> int {
	header := 4 + 4 + 4 + 2 + 20 + 2 + 32
	return header + 4 + int(read_u32le(data[header:]))
}

@(private = "file")
variable :: proc(guid: [16]u8, name: string, value: []u8) -> []u8 {
	guid := guid
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, ..guid[:])
	put_le(&b, u64(len(name)), 8)
	put_le(&b, u64(len(value)), 8)
	for ch in transmute([]u8)name {
		append(&b, ch, 0)
	}
	append(&b, ..value)
	return b[:]
}

@(private = "file")
signature_list :: proc(type: [16]u8, signature: []u8) -> []u8 {
	type := type
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, ..type[:])
	put_le(&b, u64(28 + 16 + len(signature)), 4)
	put_le(&b, 0, 4)
	put_le(&b, u64(16 + len(signature)), 4)
	append(&b, ..make([]u8, 16, context.temp_allocator))
	append(&b, ..signature)
	return b[:]
}

// A UEFI_IMAGE_LOAD_EVENT whose device path is a file path.
@(private = "file")
image_load_event :: proc(path: string) -> []u8 {
	node := make([dynamic]u8, context.temp_allocator)
	append(&node, 0x04, 0x04)
	put_le(&node, u64(4 + 2 * len(path) + 2), 2)
	for ch in transmute([]u8)path {
		append(&node, ch, 0)
	}
	append(&node, 0, 0)
	append(&node, 0x7f, 0xff, 4, 0)

	b := make([dynamic]u8, context.temp_allocator)
	put_le(&b, 0x1000, 8)
	put_le(&b, 0x2000, 8)
	put_le(&b, 0, 8)
	put_le(&b, u64(len(node)), 8)
	append(&b, ..node[:])
	return b[:]
}

@(private = "file")
find_digest :: proc(log: []u8, digest: Digest) -> int {
	digest := digest
	return strings.index(string(log), string(digest[:]))
}

// A log as systemd writes it, made by hand: four boot phases into register
// 11; the machine ID, a file system and a volume key into register 15; and
// a record about one of systemd's NV-index registers. With the register
// values its records add up to, worked out apart from this code.
@(private = "file")
SYSTEMD_LOG :: #load("testdata/tpm2-measure.log")
@(private = "file")
SYSTEMD_PCRS :: #load("testdata/tpm2-measure.pcrs", string)

// The firmware's log that goes with it, and the register values quoted.
@(private = "file")
systemd_boot :: proc() -> (u: Uefi_Log) {
	u = start_log()
	finish_log(&u)
	text := SYSTEMD_PCRS
	for line in strings.split_lines_iterator(&text) {
		register, _, value := strings.partition(line, " ")
		index := 11 if register == "11" else 15
		assert(from_hex(value, u.values[index][:]))
	}
	return
}

@(test)
systemd_s_log_makes_registers_11_and_15_replay :: proc(t: ^testing.T) {
	u := systemd_boot()
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, systemd = Runtime_Log{data = SYSTEMD_LOG})
	testing.expect_value(t, boot.problem, "")
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 11 | 1 << 15))
	testing.expect_value(t, boot.unexplained, u32(0))

	systemd, given := boot.systemd.?
	testing.expect(t, given)
	testing.expect_value(t, systemd.problem, "")
	testing.expect_value(t, systemd.records, 7)
	testing.expect_value(t, systemd.used, 7)
	// The volume key's digest is not of its text, so it is not listed.
	expected := []Systemd_Measurement {
		{11, "phase", "enter-initrd"},
		{15, "machine-id", "machine-id:5d6f1b2a9c8e4f7a8b0c1d2e3f405162"},
		{11, "phase", "leave-initrd"},
		{15, "filesystem", "file-system:/:ext4:7f3c2a10-1b2c-4d5e-8f90-a1b2c3d4e5f6:root:9a8b7c6d-5e4f-4a3b-2c1d-0e9f8a7b6c5d:root"},
		{11, "phase", "sysinit"},
		{11, "phase", "ready"},
	}
	testing.expect_value(t, len(systemd.measurements), len(expected))
	for measurement, i in systemd.measurements {
		if i < len(expected) {
			testing.expect_value(t, measurement, expected[i])
		}
	}

	b := strings.builder_make(context.temp_allocator)
	write_boot(&b, boot)
	verdict := strings.to_string(b)
	testing.expect(t, strings.contains(verdict, `"systemd":{"records":7,"used":7,"measurements":[{"register":11,"type":"phase","text":"enter-initrd"},`))
	testing.expect(t, strings.has_suffix(verdict, `,"ima":null}`))

	// Without the log, neither register is explained.
	boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator)
	testing.expect_value(t, boot.unexplained, u32(1 << 11 | 1 << 15))
	_, given = boot.systemd.?
	testing.expect(t, !given)
}

@(test)
records_after_the_quote_are_left_out :: proc(t: ^testing.T) {
	u := systemd_boot()
	digest := digest_of_text("shutdown")
	later := strings.concatenate(
		{
			string(SYSTEMD_LOG),
			"\x1e{\"pcr\":11,\"digests\":[{\"hashAlg\":\"sha256\",\"digest\":\"",
			to_hex(digest[:]),
			"\"}],\"content_type\":\"systemd\",\"content\":{\"string\":\"shutdown\",\"eventType\":\"phase\"}}\n",
		},
		context.temp_allocator,
	)
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, systemd = Runtime_Log{data = transmute([]u8)later})
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 11 | 1 << 15))
	systemd := boot.systemd.? or_else {}
	testing.expect_value(t, systemd.records, 8)
	testing.expect_value(t, systemd.used, 7)
	last := systemd.measurements[len(systemd.measurements) - 1] if len(systemd.measurements) > 0 else {}
	testing.expect_value(t, last.text, "ready")
}

@(test)
a_changed_systemd_record_leaves_its_register_unexplained :: proc(t: ^testing.T) {
	u := systemd_boot()
	// One digit of the file system's digest.
	changed, replaced := strings.replace(string(SYSTEMD_LOG), "03fbe8f4", "03fbe8f5", 1, context.temp_allocator)
	assert(replaced)
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, systemd = Runtime_Log{data = transmute([]u8)changed})
	testing.expect_value(t, boot.problem, "")
	testing.expect_value(t, boot.unexplained, u32(1 << 15))
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 11))
	systemd := boot.systemd.? or_else {}
	for measurement in systemd.measurements {
		testing.expect_value(t, measurement.register, 11)
	}

	// A log that cannot be read explains nothing, and says why.
	boot = read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, systemd = Runtime_Log{data = transmute([]u8)string("\x1e{\"pcr\":")})
	testing.expect_value(t, boot.unexplained, u32(1 << 11 | 1 << 15))
	testing.expect_value(t, (boot.systemd.? or_else {}).problem, "malformed")
}

@(test)
systemd_s_records_follow_the_firmware_s_events :: proc(t: ^testing.T) {
	// systemd-stub measures a unified kernel image's sections into
	// register 11 before systemd's phases are.
	u := start_log()
	add_uki_section(&u, ".linux", "a kernel")
	finish_log(&u)
	records, problem := parse_systemd_log(SYSTEMD_LOG, context.temp_allocator)
	assert(problem == "")
	for record in records {
		extend_register(&u.values[record.pcr], record.sha256)
	}
	boot := read_boot(u.log[:], ALL_REGISTERS, u.values, context.temp_allocator, systemd = Runtime_Log{data = SYSTEMD_LOG})
	testing.expect_value(t, boot.unexplained, u32(0))
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 11 | 1 << 15))
}

// An entry of IMA's binary log in the "ima-ng" template.
@(private = "file")
add_ima_entry :: proc(log: ^[dynamic]u8, path: string, file_digest: Digest, violation := false) -> (extended: Digest) {
	file_digest := file_digest
	data := make([dynamic]u8, context.temp_allocator)
	put_le(&data, u64(len("sha256:\x00") + DIGEST_SIZE), 4)
	append(&data, "sha256:\x00")
	append(&data, ..file_digest[:])
	put_le(&data, u64(len(path) + 1), 4)
	append(&data, path)
	append(&data, 0)

	put_le(log, 10, 4)
	// What the log has for SHA-1, which is not read; zeros for a
	// violation.
	template_digest: [20]u8
	if !violation {
		template_digest = 0x5a
	}
	append(log, ..template_digest[:])
	put_le(log, u64(len("ima-ng")), 4)
	append(log, "ima-ng")
	put_le(log, u64(len(data)), 4)
	append(log, ..data[:])

	if violation {
		return 0xff
	}
	hash.hash_bytes_to_buffer(.SHA256, data[:], extended[:])
	return
}

@(private = "file")
Ima_Fixture :: struct {
	log:    [dynamic]u8,
	values: []Digest,
	firmware: Uefi_Log,
}

// The firmware's log, and IMA's with a boot aggregate, two files and a
// violation, and the values they add up to.
@(private = "file")
make_ima_log :: proc() -> (f: Ima_Fixture) {
	f.firmware = start_log()
	finish_log(&f.firmware)
	f.values = f.firmware.values
	f.log = make([dynamic]u8, context.temp_allocator)
	extend_register(&f.values[10], add_ima_entry(&f.log, "boot_aggregate", 0x01))
	extend_register(&f.values[10], add_ima_entry(&f.log, "/usr/bin/bash", 0x02))
	extend_register(&f.values[10], add_ima_entry(&f.log, "/var/log/open-for-writing", 0, violation = true))
	extend_register(&f.values[10], add_ima_entry(&f.log, "/usr/lib64/libc.so.6", 0x03))
	return
}

@(test)
ima_s_log_makes_register_10_replay :: proc(t: ^testing.T) {
	f := make_ima_log()
	quoted := len(f.log)
	// Files measured after the quote, which the copy lacd read holds.
	add_ima_entry(&f.log, "/usr/bin/later", 0x04)

	boot := read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, ima = Runtime_Log{data = f.log[:]})
	testing.expect_value(t, boot.replayed, u32(1 << 0 | 1 << 10))
	testing.expect_value(t, boot.unexplained, u32(0))
	ima := boot.ima.? or_else {}
	testing.expect_value(t, ima.problem, "")
	testing.expect_value(t, ima.entries, 5)
	testing.expect_value(t, ima.used, 4)
	testing.expect_value(t, ima.violations, 1)
	testing.expect_value(t, len(ima.files), 3)
	if len(ima.files) == 3 {
		testing.expect_value(t, ima.files[0].path, "boot_aggregate")
		testing.expect_value(t, ima.files[1], Ima_File{"ima-ng", strings.concatenate({"sha256:", strings.repeat("02", 32, context.temp_allocator)}, context.temp_allocator), "/usr/bin/bash"})
		testing.expect_value(t, ima.files[2].path, "/usr/lib64/libc.so.6")
	}
	b := strings.builder_make(context.temp_allocator)
	write_boot(&b, boot)
	testing.expect(t, strings.contains(strings.to_string(b), `"ima":{"entries":5,"used":4,"violations":1,"files":[{"template":"ima-ng","digest":"sha256:0101`))

	// The same, cut at the size the quote covered.
	boot = read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, ima = Runtime_Log{data = f.log[:quoted]})
	testing.expect_value(t, boot.unexplained, u32(0))
}

@(test)
a_changed_ima_entry_leaves_register_10_unexplained :: proc(t: ^testing.T) {
	f := make_ima_log()
	// A path, which is part of what is hashed.
	at := strings.index(string(f.log[:]), "/usr/bin/bash")
	f.log[at + 9] = 'z'
	boot := read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, ima = Runtime_Log{data = f.log[:]})
	testing.expect_value(t, boot.problem, "")
	testing.expect_value(t, boot.unexplained, u32(1 << 10))
	ima := boot.ima.? or_else {}
	testing.expect_value(t, ima.used, 0)
	testing.expect_value(t, len(ima.files), 0)
}

@(test)
a_withheld_ima_log_explains_nothing :: proc(t: ^testing.T) {
	f := make_ima_log()
	boot := read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, ima = Runtime_Log{problem = "withheld"})
	testing.expect_value(t, boot.unexplained, u32(1 << 10))
	b := strings.builder_make(context.temp_allocator)
	write_boot(&b, boot)
	testing.expect(t, strings.has_suffix(strings.to_string(b), `"systemd":null,"ima":{"problem":"withheld"}}`))

	// The oldest template, which is hashed differently, is not read.
	old := make([dynamic]u8, context.temp_allocator)
	put_le(&old, 10, 4)
	append(&old, ..make([]u8, 20, context.temp_allocator))
	put_le(&old, 3, 4)
	append(&old, "ima")
	boot = read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, ima = Runtime_Log{data = old[:]})
	testing.expect_value(t, (boot.ima.? or_else {}).problem, "the \"ima\" template is not supported")
}

@(test)
every_cut_off_ima_or_systemd_log_is_read_without_harm :: proc(t: ^testing.T) {
	f := make_ima_log()
	for length in 0 ..< len(f.log) {
		read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, ima = Runtime_Log{data = f.log[:length]})
	}
	systemd := SYSTEMD_LOG
	for length in 0 ..< len(systemd) {
		read_boot(f.firmware.log[:], ALL_REGISTERS, f.values, context.temp_allocator, systemd = Runtime_Log{data = systemd[:length]})
	}
}
