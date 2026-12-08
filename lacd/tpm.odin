// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Asks the machine's TPM to vouch for lacd's signing key: a quote of the
// platform configuration registers, which record what the machine booted,
// that also covers a hash of the key and of the asker's nonce. How the TPM
// is spoken to is in tpm/; what a quote does and does not show is described
// in evidence/attestation.odin.

import "core:fmt"
import "core:os"
import "core:strings"

import "../evidence"
import "../tpm"

// A TPM takes its time, and lacd does nothing else meanwhile.
ATTESTATION_INTERVAL :: 1000 * MILLISECOND

Tpm :: struct {
	using device: tpm.Tpm,
	next_allowed: i64, // in now_ns() time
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

// The reply to "attest <nonce>".
attestation_reply :: proc(d: ^Daemon, nonce: string) -> string {
	if !evidence.valid_nonce(nonce) {
		return "error bad request"
	}
	t := &d.tpm
	if now_ns(d) < t.next_allowed {
		return "error busy"
	}
	t.next_allowed = now_ns(d) + ATTESTATION_INTERVAL
	if !tpm.open(&t.device) {
		return "error no tpm"
	}

	qualifying := evidence.qualifying_data(d.reports.public_key[:], nonce)
	quote, signature, values, ok := tpm.attest(&t.device, qualifying)
	if !ok {
		return "error tpm failed"
	}
	b := strings.builder_make(context.temp_allocator)
	evidence.write_attestation(
		&b, nonce, d.reports.public_key[:], t.ak[:], quote, signature[:], values,
		t.endorsement.keys[:], t.endorsement.chain[:],
	)
	return strings.to_string(b)
}

// The longest challenge lacd takes, in bytes: enough for an RSA EK of 4096
// bits.
MAX_CHALLENGE :: 768

// The reply to "activate <challenge>": the secret of a challenge a receiver
// made for the TPM's EK and AK, which the TPM gives back only if it holds
// both. It shares the limit on how often the TPM is asked with "attest".
activation_reply :: proc(d: ^Daemon, argument: string) -> string {
	if len(argument) == 0 || len(argument) % 2 != 0 || len(argument) > 2 * MAX_CHALLENGE {
		return "error bad request"
	}
	data := make([]u8, len(argument) / 2, context.temp_allocator)
	if !evidence.from_hex(argument, data) {
		return "error bad request"
	}
	challenge, parsed := evidence.parse_challenge(data)
	if !parsed {
		return "error bad request"
	}
	t := &d.tpm
	if now_ns(d) < t.next_allowed {
		return "error busy"
	}
	t.next_allowed = now_ns(d) + ATTESTATION_INTERVAL
	if !tpm.open(&t.device) {
		return "error no tpm"
	}

	secret, problem := tpm.activate_credential(&t.device, challenge, context.temp_allocator)
	switch problem {
	case .None:
	case .Unknown_Ek:
		return "error unknown ek"
	case .Auth_Required:
		return "error endorsement auth required"
	case .Refused:
		return "error refused"
	case .Failed:
		tpm.close(&t.device)
		return "error tpm failed"
	}
	b := strings.builder_make(context.temp_allocator)
	evidence.write_activation(&b, secret)
	return strings.to_string(b)
}
