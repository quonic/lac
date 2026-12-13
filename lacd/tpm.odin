// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Asks the machine's TPM to vouch for lacd's signing key: a quote of the
// platform configuration registers, which record what the machine booted,
// that also covers a hash of the key, of the asker's nonce, and of where the
// asking session's log stands (its checkpoint). How the TPM is spoken to is
// in tpm/; what a quote does and does not show is described in
// evidence/attestation.odin.
//
// A TPM can take a large part of a second to answer, and seconds to make its
// keys, so only a worker thread speaks to it (see workers.odin). The client
// that asked keeps its connection until the worker has answered.

import "core:fmt"
import "core:os"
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
	// The kernel command line, without its newline, which goes into every
	// attestation: some boot loaders log only its digest, and the receiver
	// checks it against that. Read once, before the worker starts, and not
	// changed after, so the worker reads it too.
	cmdline:      []u8,
	// systemd's and IMA's logs, which only the worker reads.
	systemd_log:  Runtime_Log,
	ima_log:      Runtime_Log,
}

// The endorsement hierarchy's password, which the TPM wants for making EKs
// and for activation with a low-range one, if the machine's owner set one.
// They give it to lacd as a systemd credential (LoadCredential= in the
// unit), so it is read once, at start, from the directory systemd puts
// credentials in. One newline at the end is not part of it. It is never
// printed.
CREDENTIAL_ENDORSEMENT_AUTH :: "endorsement-auth"

// The longest password a TPM takes: the size of its largest digest.
MAX_TPM_PASSWORD :: 64

read_endorsement_auth :: proc() -> []u8 {
	directory := os.get_env("CREDENTIALS_DIRECTORY", context.temp_allocator)
	if directory == "" {
		return nil
	}
	path := strings.concatenate({directory, "/", CREDENTIAL_ENDORSEMENT_AUTH}, context.temp_allocator)
	data, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		return nil
	}
	password := strings.trim_suffix(strings.trim_suffix(string(data), "\n"), "\r")
	if len(password) > MAX_TPM_PASSWORD {
		fmt.eprintln("lacd: the endorsement-auth credential is longer than a TPM password can be; not using it")
		return nil
	}
	return transmute([]u8)password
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
	// For an attestation: where the asking session's log stood, and the
	// kernel command line (Tpm.cmdline, not the worker's to free).
	checkpoint: evidence.Checkpoint,
	cmdline:    []u8,
	// The size of the firmware's event log, 0 if there is none.
	firmware_log_size: int,
}

Tpm_Reply :: struct {
	slot:  int,
	reply: string, // the caller frees it
	// What the worker read of systemd's and IMA's logs, and of the
	// certificates sent apart from attestations (nil if it did not read
	// them), for the event loop to serve.
	logs:  Log_Updates,
	certificates: ^Certificates,
}

tpm_start :: proc(d: ^Daemon, serve_ima: bool) {
	// Read before the worker starts, which then has the device, the password
	// with it, to itself.
	d.tpm.device.endorsement_auth = read_endorsement_auth()
	d.tpm.cmdline = tpm.read_kernel_cmdline()
	make_runtime_logs(&d.tpm, serve_ima)
	d.tpm.worker.run = run_tpm_job
	// The worker uses the device and the runtime logs; the event loop the
	// rest.
	d.tpm.worker.state = &d.tpm
	worker_start(d, &d.tpm.worker, "lacd-tpm", TAG_TPM)
	// Making the TPM's keys can take seconds on a real TPM, an RSA EK most
	// of all. Better now, while no game is waiting, than at the first
	// request for an attestation. systemd's and IMA's logs are read then
	// too, IMA's possibly large.
	worker_submit(&d.tpm.worker, Tpm_Job{request = .Open, slot = -1})
}

// Checks that the TPM may be asked now, and hands the request to the worker.
// Returns an error to send at once, or "" if the reply will come from the
// worker.
ask_tpm :: proc(
	d: ^Daemon,
	slot: int,
	request: Tpm_Request,
	argument: string,
	checkpoint := evidence.Checkpoint{},
	firmware_log_size := 0,
) -> string {
	t := &d.tpm
	if t.busy || now_ns(d) < t.next_allowed {
		return "error busy"
	}
	t.next_allowed = now_ns(d) + ATTESTATION_INTERVAL
	t.busy = true
	worker_submit(
		&t.worker,
		Tpm_Job {
			request = request,
			slot = slot,
			argument = strings.clone(argument),
			public_key = d.reports.public_key,
			checkpoint = checkpoint,
			cmdline = t.cmdline,
			firmware_log_size = firmware_log_size,
		},
	)
	return ""
}

// The reply to "attest <nonce>" from a process of `session`, or "" if the
// worker will give it.
attestation_reply :: proc(d: ^Daemon, slot: int, session: u64, nonce: string) -> string {
	if !evidence.valid_nonce(nonce) {
		return "error bad request"
	}
	log, found := d.reports.logs[session]
	if !found {
		return "error not registered"
	}
	// Where the log stands as the request is taken. Records added while
	// the worker asks the TPM come after it.
	checkpoint := evidence.Checkpoint {
		session = session,
		last    = log.next - 1,
		chain   = log.chain,
	}
	// The attestation states whether there is a firmware log, which the
	// machine may have only once its TPM driver is loaded.
	find_firmware_log(d)
	return ask_tpm(d, slot, .Attest, nonce, checkpoint, len(d.event_log.data))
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
		// Before the attestation is sent, so that the logs are served at
		// least as far as it says they are, and the certificates as they
		// were when it was made.
		take_log_updates(d, result.logs)
		take_certificates(d, result.certificates)
		if result.slot >= 0 {
			d.tpm.busy = false
			reply_to_client(d, result.slot, result.reply)
		}
		delete(result.reply)
	}
}

// Runs on the TPM worker.
run_tpm_job :: proc(state: rawptr, job: ^Tpm_Job) -> Tpm_Reply {
	t := (^Tpm)(state)
	device := &t.device
	defer delete(job.argument)
	reply := ""
	logs: Log_Updates
	// The TPM's chain is read when the device is opened: again only if it
	// was closed (the TPM failed) and opened anew.
	was_open := device.open
	lists: bit_set[evidence.Certificate_List]
	switch job.request {
	case .Open:
		tpm.open(device)
		_, logs = update_runtime_logs(t, 0)
		lists = {.Chain, .Supplied, .Supplied_Chain}
	case .Attest:
		reply, logs = attest(t, job)
		// The machine's each time, since they may be fetched while lacd
		// runs: lacd starts before the network is up.
		lists = {.Supplied, .Supplied_Chain}
	case .Activate:
		reply = activate(device, transmute([]u8)job.argument)
	}
	if !was_open && device.open {
		lists += {.Chain}
	}
	return {job.slot, strings.clone(reply), logs, read_certificates(device, lists)}
}

@(private = "file")
attest :: proc(t: ^Tpm, job: ^Tpm_Job) -> (reply: string, logs: Log_Updates) {
	device := &t.device
	if !tpm.open(device) {
		return "error no tpm", {}
	}
	qualifying := evidence.qualifying_data(job.public_key[:], job.checkpoint, job.argument)
	quote, signature, values, ok := tpm.attest(device, qualifying)
	if !ok {
		return "error tpm failed", {}
	}
	// After the quote, so that what is read holds all it covers.
	states: [evidence.Measurement_Log]evidence.Log_State
	states, logs = update_runtime_logs(t, job.firmware_log_size)
	b := strings.builder_make(context.temp_allocator)
	evidence.write_attestation(
		&b, job.argument, job.public_key[:], job.checkpoint, device.ak[:], quote, signature[:], values,
		device.endorsement.keys[:], job.cmdline, states,
	)
	return strings.to_string(b), logs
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
	case .Auth_Required:
		return "error endorsement auth required"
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
