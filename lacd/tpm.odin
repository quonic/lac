// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Asks the machine's TPM to vouch for lacd's signing key: a quote of the
// platform configuration registers, which record what the machine booted,
// that also covers a hash of the key and of the asker's nonce. How the TPM
// is spoken to is in tpm/; what a quote does and does not show is described
// in evidence/attestation.odin.
//
// A TPM can take a large part of a second to answer, and seconds to make its
// keys, so only a worker thread speaks to it (see workers.odin). The client
// that asked keeps its connection until the worker has answered.

import "core:strings"

import "../evidence"
import "../tpm"

// How often the TPM may be asked, by anyone: each request takes the TPM's
// time, which a game could otherwise take all of.
ATTESTATION_INTERVAL :: 1000 * MILLISECOND

Tpm :: struct {
	worker:       Worker(Tpm_Job, Tpm_Reply),
	// Only the worker uses the device.
	device:       tpm.Tpm,
	next_allowed: i64, // in now_ns() time
	// A client's request is with the worker.
	busy:         bool,
}

Tpm_Request :: enum {
	// Open the device and make the keys, with no one waiting.
	Open,
	Attest,
	Activate,
}

Tpm_Job :: struct {
	request:    Tpm_Request,
	// The client slot waiting for the reply.
	slot:       int,
	// The nonce, or the challenge's bytes. The worker frees it.
	argument:   string,
	public_key: [evidence.KEY_SIZE]u8,
}

Tpm_Reply :: struct {
	slot:  int,
	reply: string, // the caller frees it
}

tpm_start :: proc(d: ^Daemon) {
	d.tpm.worker.run = run_tpm_job
	d.tpm.worker.state = &d.tpm.device
	worker_start(d, &d.tpm.worker, "lacd-tpm", TAG_TPM)
	// Making the TPM's keys can take seconds on a real TPM, an RSA EK most
	// of all. Better now, while no game is waiting, than at the first
	// request for an attestation.
	worker_submit(&d.tpm.worker, Tpm_Job{request = .Open, slot = -1})
}

// Checks that the TPM may be asked now, and hands the request to the worker.
// Returns an error to send at once, or "" if the reply will come from the
// worker.
ask_tpm :: proc(d: ^Daemon, slot: int, request: Tpm_Request, argument: string) -> string {
	t := &d.tpm
	if t.busy || now_ns(d) < t.next_allowed {
		return "error busy"
	}
	t.next_allowed = now_ns(d) + ATTESTATION_INTERVAL
	t.busy = true
	worker_submit(&t.worker, Tpm_Job{request, slot, strings.clone(argument), d.reports.public_key})
	return ""
}

// The reply to "attest <nonce>", or "" if the worker will give it.
attestation_reply :: proc(d: ^Daemon, slot: int, nonce: string) -> string {
	if !evidence.valid_nonce(nonce) {
		return "error bad request"
	}
	return ask_tpm(d, slot, .Attest, nonce)
}

// The longest challenge lacd takes, in bytes: enough for an RSA EK of 4096
// bits.
MAX_CHALLENGE :: 768

// The reply to "activate <challenge>", or "" if the worker will give it: the
// secret of a challenge a receiver made for the TPM's EK and AK, which the
// TPM gives back only if it holds both. It shares the limit on how often the
// TPM is asked with "attest".
activation_reply :: proc(d: ^Daemon, slot: int, argument: string) -> string {
	if len(argument) == 0 || len(argument) % 2 != 0 || len(argument) > 2 * MAX_CHALLENGE {
		return "error bad request"
	}
	data := make([]u8, len(argument) / 2, context.temp_allocator)
	if !evidence.from_hex(argument, data) {
		return "error bad request"
	}
	if _, parsed := evidence.parse_challenge(data); !parsed {
		return "error bad request"
	}
	return ask_tpm(d, slot, .Activate, string(data))
}

// Sends what the worker answered to the clients waiting for it.
take_tpm_replies :: proc(d: ^Daemon) {
	for result in worker_take(&d.tpm.worker) {
		if result.slot >= 0 {
			d.tpm.busy = false
			reply_to_client(d, result.slot, result.reply)
		}
		delete(result.reply)
	}
}

// Runs on the TPM worker.
run_tpm_job :: proc(state: rawptr, job: ^Tpm_Job) -> Tpm_Reply {
	device := (^tpm.Tpm)(state)
	defer delete(job.argument)
	reply := ""
	switch job.request {
	case .Open:
		tpm.open(device)
	case .Attest:
		reply = attest(device, job.argument, job.public_key[:])
	case .Activate:
		reply = activate(device, transmute([]u8)job.argument)
	}
	return {job.slot, strings.clone(reply)}
}

@(private = "file")
attest :: proc(device: ^tpm.Tpm, nonce: string, public_key: []u8) -> string {
	if !tpm.open(device) {
		return "error no tpm"
	}
	qualifying := evidence.qualifying_data(public_key, nonce)
	quote, signature, values, ok := tpm.attest(device, qualifying)
	if !ok {
		return "error tpm failed"
	}
	b := strings.builder_make(context.temp_allocator)
	evidence.write_attestation(
		&b, nonce, public_key, device.ak[:], quote, signature[:], values,
		device.endorsement.keys[:], device.endorsement.chain[:],
	)
	return strings.to_string(b)
}

@(private = "file")
activate :: proc(device: ^tpm.Tpm, data: []u8) -> string {
	challenge, parsed := evidence.parse_challenge(data)
	if !parsed {
		return "error bad request"
	}
	if !tpm.open(device) {
		return "error no tpm"
	}
	secret, problem := tpm.activate_credential(device, challenge, context.temp_allocator)
	switch problem {
	case .None:
	case .Unknown_Ek:
		return "error unknown ek"
	case .Refused:
		return "error refused"
	case .Failed:
		tpm.close(device)
		return "error tpm failed"
	}
	b := strings.builder_make(context.temp_allocator)
	evidence.write_activation(&b, secret)
	return strings.to_string(b)
}
