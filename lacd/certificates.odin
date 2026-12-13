// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The certificates lacd sends apart from the attestation: those in the
// TPM's chain indices, and the EK certificates and certificates of their
// chain the machine keeps (tpm/supplied.odin). There can be more of them
// than fit in one reply, so a game fetches each list in pieces, as it does
// an event log; see evidence/certificates.odin.
//
// The TPM worker reads them: the TPM's when it opens the device, the
// machine's at every attestation too, since lac-ek-fetch may fetch them
// while lacd runs. It hands the event loop a new copy of the lists it read
// each time, which the event loop serves from then on, the attestation's
// reply going out after.

import "core:strings"

import "../evidence"
import "../tpm"

// The lists as the TPM worker last read them, and which it read. Not
// changed once made, so the worker can hand it over; the event loop takes
// the lists in it and frees what they replace.
Certificates :: struct {
	lists: [evidence.Certificate_List]evidence.Sent_Certificates,
	read:  bit_set[evidence.Certificate_List],
}

// Runs on the TPM worker. Reads the lists in `which`: the TPM's chain as
// the device holds it since it was opened, the machine's from its files.
// nil if `which` is empty.
read_certificates :: proc(device: ^tpm.Tpm, which: bit_set[evidence.Certificate_List]) -> ^Certificates {
	if which == {} {
		return nil
	}
	sent := new(Certificates)
	sent.read = which
	if .Chain in which {
		sent.lists[.Chain] = evidence.join_certificates(device.endorsement.chain[:])
	}
	if which & {.Supplied, .Supplied_Chain} != {} {
		supplied, supplied_chain := tpm.read_supplied(allocator = context.temp_allocator)
		if .Supplied in which {
			sent.lists[.Supplied] = evidence.join_certificates(supplied)
		}
		if .Supplied_Chain in which {
			sent.lists[.Supplied_Chain] = evidence.join_certificates(supplied_chain)
		}
	}
	return sent
}

// Runs on the event loop: takes the lists the TPM worker read, frees those
// they replace, and keeps the others.
take_certificates :: proc(d: ^Daemon, update: ^Certificates) {
	if update == nil {
		return
	}
	if d.certificates == nil {
		d.certificates = update
		return
	}
	for which in update.read {
		if which in d.certificates.read {
			delete(d.certificates.lists[which].data)
		}
		d.certificates.lists[which] = update.lists[which]
	}
	d.certificates.read += update.read
	free(update)
}

// The reply to "certificates <list> <offset>". Until the TPM worker has
// read the list, just after lacd starts, "busy": an empty piece would say
// the machine has none.
certificates_reply :: proc(d: ^Daemon, arguments: string) -> string {
	name, _, offset_text := strings.partition(arguments, " ")
	which, known := evidence.certificate_list_by_name(name)
	offset, ok := parse_decimal(offset_text)
	if !known || !ok || offset > evidence.MAX_CERTIFICATE_LIST {
		return "error bad request"
	}
	if d.certificates == nil || which not_in d.certificates.read {
		return "error busy"
	}
	b := strings.builder_make(context.temp_allocator)
	if !evidence.write_certificates_piece(&b, which, d.certificates.lists[which], int(offset)) {
		return "error bad request"
	}
	return strings.to_string(b)
}
