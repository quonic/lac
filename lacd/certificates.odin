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
// while lacd runs. It hands the event loop a new copy each time, which the
// event loop serves from then on, the attestation's reply going out after.

import "core:strings"

import "../evidence"
import "../tpm"

// The lists as the TPM worker last read them. Not changed once made, so the
// worker can hand it over; the event loop frees it when it takes the next.
Certificates :: struct {
	lists: [evidence.Certificate_List]evidence.Sent_Certificates,
}

// Runs on the TPM worker.
read_certificates :: proc(device: ^tpm.Tpm) -> ^Certificates {
	supplied, supplied_chain := tpm.read_supplied(allocator = context.temp_allocator)
	sent := new(Certificates)
	sent.lists[.Chain] = evidence.join_certificates(device.endorsement.chain[:])
	sent.lists[.Supplied] = evidence.join_certificates(supplied)
	sent.lists[.Supplied_Chain] = evidence.join_certificates(supplied_chain)
	return sent
}

// Runs on the event loop: takes what the TPM worker read, and frees what it
// replaces.
take_certificates :: proc(d: ^Daemon, update: ^Certificates) {
	if update == nil {
		return
	}
	if d.certificates != nil {
		for list in d.certificates.lists {
			delete(list.data)
		}
		free(d.certificates)
	}
	d.certificates = update
}

// The reply to "certificates <list> <offset>". Until the TPM worker has
// read them, every list is empty.
certificates_reply :: proc(d: ^Daemon, arguments: string) -> string {
	name, _, offset_text := strings.partition(arguments, " ")
	which, known := evidence.certificate_list_by_name(name)
	offset, ok := parse_decimal(offset_text)
	if !known || !ok || offset > evidence.MAX_CERTIFICATE_LIST {
		return "error bad request"
	}
	list: evidence.Sent_Certificates
	if d.certificates != nil {
		list = d.certificates.lists[which]
	} else {
		list = evidence.join_certificates(nil, context.temp_allocator)
	}
	b := strings.builder_make(context.temp_allocator)
	if !evidence.write_certificates_piece(&b, which, list, int(offset)) {
		return "error bad request"
	}
	return strings.to_string(b)
}
