// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The event logs, which a receiver replays against a quote to learn what
// the machine booted; see evidence/eventlog.odin and
// evidence/runtime_logs.odin.
//
// The firmware's is complete by the time lacd starts, so it is read once.
// So is the kernel command line, which goes into every attestation: some
// boot loaders log only its digest, and the receiver checks it against that.
//
// systemd's and IMA's grow while the machine runs. Each is read on after
// every quote, and the attestation states how large it was then: systemd
// writes its record under a lock it holds across the extend, and IMA adds
// its entry before it extends, so that much holds everything the quote
// covers. lacd keeps what it read and only ever adds to it, so what it
// serves later starts with what it served before.
//
// IMA's log names every file the kernel's policy measured, for every user
// of the machine, which is more than lacd otherwise tells a game. It is read
// and served only if the machine's owner says so (--ima-log).

import "core:crypto/hash"
import "core:strings"

import "../evidence"
import "../tpm"

Event_Log :: struct {
	data:    []u8, // nil if the machine has none
	digest:  evidence.Digest,
	cmdline: []u8,
	systemd: Served_Log,
	ima:     Served_Log,
}

Served_Log :: struct {
	using log: tpm.Growing_Log,
	// Of `data` as it stands.
	digest:    evidence.Digest,
	withheld:  bool,
}

read_event_log :: proc(serve_ima: bool) -> (log: Event_Log) {
	log.data = tpm.read_event_log()
	if log.data != nil {
		hash.hash_bytes_to_buffer(.SHA256, log.data, log.digest[:])
	}
	log.cmdline = tpm.read_kernel_cmdline()
	log.systemd.log = tpm.make_growing_log(tpm.SYSTEMD_LOG_PATH, evidence.MAX_LOG_SIZE[.Systemd], lock = true)
	log.ima.log = tpm.make_growing_log(tpm.IMA_LOG_PATH, evidence.MAX_LOG_SIZE[.Ima])
	log.ima.withheld = !serve_ima
	update_event_logs(&log)
	return
}

// Reads what systemd and IMA added to their logs; called right after each
// quote. Returns what the attestation says about each log.
update_event_logs :: proc(log: ^Event_Log) -> (states: [evidence.Measurement_Log]evidence.Log_State) {
	states[.Firmware] = {size = len(log.data)} if log.data != nil else {problem = "none"}
	served := [?]struct {
		which: evidence.Measurement_Log,
		log:   ^Served_Log,
	}{{.Systemd, &log.systemd}, {.Ima, &log.ima}}
	for entry in served {
		served := entry.log
		if served.withheld {
			states[entry.which] = {problem = "withheld"}
			continue
		}
		before := len(served.data)
		tpm.update_growing_log(served)
		if len(served.data) != before {
			hash.hash_bytes_to_buffer(.SHA256, served.data[:], served.digest[:])
		}
		switch {
		case served.too_large:
			states[entry.which] = {problem = "too large"}
		case len(served.data) == 0:
			states[entry.which] = {problem = "none"}
		case:
			states[entry.which] = {size = len(served.data)}
		}
	}
	return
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
		data, digest = d.event_log.data, d.event_log.digest
	case .Systemd, .Ima:
		served := &d.event_log.systemd if which == .Systemd else &d.event_log.ima
		switch {
		case served.withheld:
			return "error withheld"
		case served.too_large:
			return "error too large"
		}
		data, digest = served.data[:], served.digest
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
