// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The event logs, which a receiver replays against a quote to learn what
// the machine booted; see evidence/eventlog.odin and
// evidence/runtime_logs.odin.
//
// The firmware's is complete by the time lacd starts, so it is read once.
// lacd can start before the TPM's driver is loaded, though, and then the log
// is not there yet; it is looked for again when asked for, or when an
// attestation is.
//
// systemd's and IMA's grow while the machine runs. The TPM worker reads on
// after every quote, and the attestation states how large each was then:
// systemd writes its record under a lock it holds across the extend, and
// IMA adds its entry before it extends, so that much holds everything the
// quote covers. What the worker read it hands to the event loop as a new
// copy, which starts with the one before, so what lacd serves later starts
// with what it served before.
//
// IMA's log names every file the kernel's policy measured, for every user
// of the machine, which is more than lacd otherwise tells a game. It is read
// and served only if the machine's owner says so (--ima-log).

import "core:crypto/hash"
import "core:strings"

import "../evidence"
import "../tpm"

Event_Log :: struct {
	data:    []u8, // the firmware's; nil if the machine has none
	digest:  evidence.Digest,
	// systemd's and IMA's, as the TPM worker last read them.
	systemd: Served_Log,
	ima:     Served_Log,
}

// systemd's or IMA's log as the event loop serves it.
Served_Log :: struct {
	copy:    ^Log_Copy, // nil while there is nothing to serve
	// Why there is nothing: "none", "withheld" or "too large".
	problem: string,
}

// A growing log as it stood when the TPM worker read it. It is not changed
// once made, so the worker, which makes the next copy from it, and the event
// loop, which serves it, can both read it. The event loop frees it when it
// takes the next one.
Log_Copy :: struct {
	data:   []u8,
	digest: evidence.Digest,
}

// systemd's or IMA's log as the TPM worker reads it.
Runtime_Log :: struct {
	file:     tpm.Growing_Log, // only what was read since the last copy
	withheld: bool,
	// The last copy made, which the event loop has or is about to have.
	latest:   ^Log_Copy,
}

// What the TPM worker read of systemd's and IMA's logs, for the event loop.
Log_Updates :: struct {
	read:    bool, // false if the job read nothing
	systemd: Served_Log,
	ima:     Served_Log,
}

// The firmware's log, as far as the machine has one now.
read_event_log :: proc(serve_ima: bool) -> (log: Event_Log) {
	read_firmware_log(&log)
	log.systemd.problem = "none"
	log.ima.problem = "none" if serve_ima else "withheld"
	return
}

@(private = "file")
read_firmware_log :: proc(log: ^Event_Log) {
	log.data = tpm.read_event_log()
	if log.data != nil {
		hash.hash_bytes_to_buffer(.SHA256, log.data, log.digest[:])
	}
}

// Looks for the firmware's log again if it was not there.
find_firmware_log :: proc(d: ^Daemon) {
	if d.event_log.data == nil {
		read_firmware_log(&d.event_log)
	}
}

make_runtime_logs :: proc(t: ^Tpm, serve_ima: bool) {
	t.systemd_log.file = tpm.make_growing_log(tpm.SYSTEMD_LOG_PATH, evidence.MAX_LOG_SIZE[.Systemd], lock = true)
	t.ima_log.file = tpm.make_growing_log(tpm.IMA_LOG_PATH, evidence.MAX_LOG_SIZE[.Ima])
	t.ima_log.withheld = !serve_ima
}

// Runs on the TPM worker: reads what systemd and IMA added to their logs,
// right after a quote. Returns what the attestation says about each, and
// what the event loop is to serve.
update_runtime_logs :: proc(
	t: ^Tpm,
	firmware_size: int,
) -> (
	states: [evidence.Measurement_Log]evidence.Log_State,
	updates: Log_Updates,
) {
	states[.Firmware] = {size = firmware_size} if firmware_size > 0 else {problem = "none"}
	updates.read = true
	states[.Systemd], updates.systemd = update_runtime_log(&t.systemd_log)
	states[.Ima], updates.ima = update_runtime_log(&t.ima_log)
	return
}

@(private = "file")
update_runtime_log :: proc(log: ^Runtime_Log) -> (state: evidence.Log_State, served: Served_Log) {
	if log.withheld {
		return {problem = "withheld"}, {problem = "withheld"}
	}
	tpm.update_growing_log(&log.file)
	switch {
	case log.file.too_large:
		log.latest = nil
	case len(log.file.data) > 0:
		// A new copy: the last one and what was added since.
		before: []u8
		if log.latest != nil {
			before = log.latest.data
		}
		grown := new(Log_Copy)
		grown.data = make([]u8, len(before) + len(log.file.data))
		n := copy_slice(grown.data, before)
		copy_slice(grown.data[n:], log.file.data[:])
		hash.hash_bytes_to_buffer(.SHA256, grown.data, grown.digest[:])
		clear(&log.file.data)
		log.latest = grown
	}
	served.copy = log.latest
	switch {
	case log.file.too_large:
		served.problem = "too large"
	case log.latest == nil:
		served.problem = "none"
	}
	if served.problem != "" {
		return {problem = served.problem}, served
	}
	return {size = len(log.latest.data)}, served
}

// Runs on the event loop: takes what the TPM worker read, and frees the
// copies it replaces, which the worker no longer uses.
take_log_updates :: proc(d: ^Daemon, updates: Log_Updates) {
	if !updates.read {
		return
	}
	take_log_update(&d.event_log.systemd, updates.systemd)
	take_log_update(&d.event_log.ima, updates.ima)
}

@(private = "file")
take_log_update :: proc(served: ^Served_Log, update: Served_Log) {
	if served.copy != nil && served.copy != update.copy {
		delete(served.copy.data)
		free(served.copy)
	}
	served^ = update
}

// The reply to "eventlog [<log>] <offset>", the log being "firmware" if it
// is not named.
event_log_reply :: proc(d: ^Daemon, arguments: string) -> string {
	which := evidence.Measurement_Log.Firmware
	offset_text := arguments
	if name, _, rest := strings.partition(arguments, " "); rest != "" {
		known: bool
		if which, known = evidence.log_by_name(name); !known {
			return "error bad request"
		}
		offset_text = rest
	}
	offset, ok := parse_decimal(offset_text)
	if !ok {
		return "error bad request"
	}

	data: []u8
	digest: evidence.Digest
	switch which {
	case .Firmware:
		find_firmware_log(d)
		data, digest = d.event_log.data, d.event_log.digest
	case .Systemd, .Ima:
		served := &d.event_log.systemd if which == .Systemd else &d.event_log.ima
		switch served.problem {
		case "withheld":
			return "error withheld"
		case "too large":
			return "error too large"
		}
		if served.copy != nil {
			data, digest = served.copy.data, served.copy.digest
		}
	}
	if len(data) == 0 {
		return "error no event log"
	}
	b := strings.builder_make(context.temp_allocator)
	if offset > u64(len(data)) || !evidence.write_event_log_piece(&b, which, data, digest, int(offset)) {
		return "error bad request"
	}
	return strings.to_string(b)
}
