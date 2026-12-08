// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The TPM event log, which a receiver replays against a quote to learn what
// the machine booted; see evidence/eventlog.odin. The firmware's part of it
// is complete by the time lacd starts, so it is read once. So is the kernel
// command line, which goes into every attestation: some boot loaders log only
// its digest, and the receiver checks it against that.

import "core:crypto/hash"
import "core:strings"

import "../evidence"
import "../tpm"

Event_Log :: struct {
	data:    []u8, // nil if the machine has none
	digest:  evidence.Digest,
	cmdline: []u8,
}

read_event_log :: proc() -> (log: Event_Log) {
	log.data = tpm.read_event_log()
	if log.data != nil {
		hash.hash_bytes_to_buffer(.SHA256, log.data, log.digest[:])
	}
	log.cmdline = tpm.read_kernel_cmdline()
	return
}

// The reply to "eventlog <offset>".
event_log_reply :: proc(d: ^Daemon, arguments: string) -> string {
	offset, ok := parse_decimal(arguments)
	if !ok {
		return "error bad request"
	}
	if d.event_log.data == nil {
		return "error no event log"
	}
	b := strings.builder_make(context.temp_allocator)
	if offset > u64(len(d.event_log.data)) ||
	   !evidence.write_event_log_piece(&b, d.event_log.data, d.event_log.digest, int(offset)) {
		return "error bad request"
	}
	return strings.to_string(b)
}
