// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lac-verify checks what a game passed on from lacd. It runs wherever the
// judging is done, which is not the machine being judged, and it needs
// nothing but its input: no network, no state of its own. Whoever calls it
// remembers, between calls, the key, the last record number and the chain
// value it printed, and hands them back the next time.
//
//   lac-verify report --nonce N [--after A] [--key K] [--chain C]
//                     [--checkpoint L:C] [--require R,...] < report
//   lac-verify attest --nonce N --key K [--ak A] [--event-log F]
//                     [--ek-roots D] [--ek-roots-add D] [--ek-cert C]
//                     [--crl L] < attestation
//   lac-verify challenge --ak A --ek E
//   lac-verify activation --answer S < reply
//
// It prints one line of JSON saying whether the input is valid, followed for
// a valid report by the records it carried. Exit status 0 means valid.
//
// A valid attestation's verdict says, as "session", "last" and "chain",
// where the session's log stood when lacd asked the TPM: the TPM vouches
// that record "last" had that chain value. --checkpoint passes them on to
// "report" as <last>:<chain>; a report whose records reach that record then
// has to agree with it, or is not valid, and its verdict says "checkpoint":
// true. Until one reaches it, "checkpoint" is false and the receiver passes
// it again.
//
// --require names what the machine must show besides a valid report; see
// evidence/requirements.odin. The first line then also lists, as "unmet",
// the ones this report shows unmet, and if there are any the exit status is
// 3. The report is still valid, and its key and chain are still the ones to
// pass next time.
//
// --event-log names a file holding the pieces of the event logs that "lac
// eventlog" or lac_event_log() gave: the firmware's, and systemd's and
// IMA's where lacd serves them. A valid attestation's verdict then also
// says, as "boot", which registers the logs replay to and what they say
// about the boot; see evidence/eventlog.odin. A log that does not replay, or
// cannot be read, leaves the attestation valid and says so there.
//
// A valid attestation's verdict also says, as "ek", whether the TPM's
// endorsement key has a certificate from a TPM maker; see evidence/ek.odin.
// The makers' authorities it checks against are built in (ekroots/);
// --ek-roots names a directory of certificates to use instead, DER or PEM,
// those that issued themselves as roots; --ek-roots-add names one to check
// against as well, for an authority newer than the built-in ones. The
// verdict's "roots_as_of" says how old the built-in ones are, where they
// were used. --ek-cert names a file with the EK
// certificate, for a TPM that does not hold its own. --crl names a file of
// certificate revocation lists, or a directory of them, DER or PEM, from the
// makers' authorities; without it, whether the certificate was revoked is
// "unknown". Either way, the attestation stays valid if the check fails.
//
// A verified EK says that a TPM maker made a TPM with that key, not that it
// is the TPM whose key (the AK) signed the attestation. "challenge" makes a
// challenge that only a TPM holding both can answer, from the "ak" and the
// "ek" "public" of an attestation's verdict, and prints
// {"challenge":"<hex>","answer":"<hex>"}. The challenge goes to the game,
// which has lacd answer it ("lac activate" or lac_activate()); the answer
// is kept, and "activation" checks lacd's reply against it. See
// evidence/credential.odin.

import "core:crypto"
import "core:encoding/pem"
import "core:fmt"
import "core:os"
import "core:strings"

import "../ekroots"
import "../evidence"

// Larger than anything lacd sends in one reply.
MAX_INPUT :: 1 << 20

main :: proc() {
	args := os.args[1:]
	if len(args) < 1 {
		usage()
	}
	switch args[0] {
	case "report", "attest", "challenge", "activation":
	case:
		usage()
	}
	options := make(map[string]string)
	for i := 1; i < len(args); i += 2 {
		if i + 1 >= len(args) || !strings.has_prefix(args[i], "--") {
			usage()
		}
		options[args[i][2:]] = args[i + 1]
	}
	switch args[0] {
	case "challenge":
		make_challenge(&options)
	case "activation":
		check_activation(&options)
	}
	nonce, has_nonce := take_option(&options, "nonce")
	if !has_nonce {
		usage()
	}

	input, err := os.read_entire_file(os.stdin, context.allocator)
	if err != nil || len(input) > MAX_INPUT {
		fmt.eprintln("lac-verify: cannot read the input")
		os.exit(2)
	}

	valid: bool
	if args[0] == "report" {
		expected := evidence.Expectation {
			nonce = nonce,
		}
		if after, given := take_option(&options, "after"); given {
			ok: bool
			if expected.after, ok = parse_decimal(after); !ok {
				usage()
			}
		}
		expected.key, _ = take_option(&options, "key")
		expected.chain, _ = take_option(&options, "chain")
		if checkpoint, given := take_option(&options, "checkpoint"); given {
			last_text, _, chain := strings.partition(checkpoint, ":")
			digest: evidence.Digest
			ok: bool
			expected.checkpoint_last, ok = parse_decimal(last_text)
			if !ok || !evidence.from_hex(chain, digest[:]) {
				usage()
			}
			expected.checkpoint_chain = chain
		}
		required: evidence.Requirements
		require_text, has_require := take_option(&options, "require")
		if has_require {
			ok: bool
			if required, ok = evidence.parse_requirements(require_text); !ok {
				usage()
			}
		}
		if len(options) != 0 {
			usage()
		}
		report := evidence.verify_report(string(input), expected)
		unmet := evidence.unmet_requirements(report, required) if report.valid else {}
		valid = print_report(report, unmet if has_require else nil)
		if valid && unmet != {} {
			os.exit(3)
		}
	} else {
		expected := evidence.Attestation_Expectation {
			nonce = nonce,
		}
		has_key: bool
		expected.key, has_key = take_option(&options, "key")
		expected.ak, _ = take_option(&options, "ak")
		log_path, has_log := take_option(&options, "event-log")
		roots_path, has_roots := take_option(&options, "ek-roots")
		added_path, has_added := take_option(&options, "ek-roots-add")
		cert_path, has_cert := take_option(&options, "ek-cert")
		crl_path, has_crl := take_option(&options, "crl")
		if !has_key || len(options) != 0 {
			usage()
		}
		result := evidence.verify_attestation(string(input), expected)
		boot: Maybe(evidence.Boot)
		ek: evidence.Ek_Check
		if result.valid {
			if has_log {
				boot = read_boot(log_path, result)
			}
			store := ekroots.bundled()
			if has_roots {
				problem: string
				if store, problem = ekroots.from_directory(roots_path); problem != "" {
					fmt.eprintfln("lac-verify: %s", problem)
					os.exit(2)
				}
			}
			if has_added {
				if problem := ekroots.add_directory(&store, added_path); problem != "" {
					fmt.eprintfln("lac-verify: %s", problem)
					os.exit(2)
				}
			}
			if has_crl {
				if problem := ekroots.add_crls(&store, crl_path); problem != "" {
					fmt.eprintfln("lac-verify: %s", problem)
					os.exit(2)
				}
			}
			extra: []u8
			if has_cert {
				extra = read_certificate(cert_path)
			}
			ek = evidence.check_ek(result.ek, result.ek_chain, extra, &store)
			if !has_roots {
				ek.roots_as_of = ekroots.as_of()
			}
		}
		valid = print_attestation(result, boot, ek)
	}
	os.exit(0 if valid else 1)
}

take_option :: proc(options: ^map[string]string, name: string) -> (value: string, given: bool) {
	value, given = options[name]
	delete_key(options, name)
	return
}

// `unmet` is nil if nothing was required.
print_report :: proc(report: evidence.Report, unmet: Maybe(evidence.Requirements)) -> bool {
	if !report.valid {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, report.problem)
		return false
	}
	b := strings.builder_make()
	fmt.sbprintf(
		&b,
		`{{"valid":true,"session":%d,"first":%d,"last":%d,"latest":%d,"lost":%d,"continuous":%v,"checkpoint":%v,"key":"%s","chain":"%s"`,
		report.session, report.first, report.last, report.latest, report.lost, report.continuous,
		report.checkpoint, report.key, report.chain,
	)
	if unmet, required := unmet.?; required {
		strings.write_string(&b, `,"unmet":[`)
		next := 0
		for requirement in unmet {
			fmt.sbprintf(&b, `%s"%s"`, "," if next > 0 else "", evidence.REQUIREMENT_NAMES[requirement])
			next += 1
		}
		strings.write_byte(&b, ']')
	}
	strings.write_byte(&b, '}')
	fmt.println(strings.to_string(b))
	for record in report.records {
		fmt.println(record)
	}
	return true
}

// What the event logs in the file at `path` say, replayed against the
// registers `result` quoted. The firmware's log must be there; systemd's and
// IMA's are used as far as the attestation says they were when it was made.
read_boot :: proc(path: string, result: evidence.Attestation) -> evidence.Boot {
	text, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		fmt.eprintfln("lac-verify: cannot read %s", path)
		os.exit(2)
	}
	// In hex, with the rest of each piece.
	most := 0
	for size in evidence.MAX_LOG_SIZE {
		most += 3 * size
	}
	if len(text) > most {
		return {problem = "too large"}
	}
	logs, problems, problem := evidence.assemble_event_logs(string(text))
	if problem == "" && logs[.Firmware] == nil {
		problem = problems[.Firmware] if problems[.Firmware] != "" else "pieces missing or out of order"
	}
	if problem != "" {
		return {problem = problem}
	}
	runtime_log :: proc(log: []u8, problem: string, state: evidence.Log_State) -> evidence.Runtime_Log {
		switch {
		case state.problem != "":
			return {problem = state.problem}
		case problem != "":
			return {problem = problem}
		case log == nil:
			return {problem = "not given"}
		case len(log) < state.size:
			return {problem = "shorter than when quoted"}
		}
		return {data = log[:state.size]}
	}
	return evidence.read_boot(
		logs[.Firmware],
		result.pcr_mask,
		result.pcr_values,
		cmdline = result.cmdline,
		systemd = runtime_log(logs[.Systemd], problems[.Systemd], result.logs[.Systemd]),
		ima = runtime_log(logs[.Ima], problems[.Ima], result.logs[.Ima]),
	)
}

// A certificate from a file, DER or PEM.
read_certificate :: proc(path: string) -> []u8 {
	data, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		fmt.eprintfln("lac-verify: cannot read %s", path)
		os.exit(2)
	}
	if block, _, pem_err := pem.decode(data); pem_err == nil && block != nil {
		return block.data[:]
	}
	return data
}

// `boot` is nil if no event log was given.
print_attestation :: proc(result: evidence.Attestation, boot: Maybe(evidence.Boot), ek: evidence.Ek_Check) -> bool {
	if !result.valid {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, result.problem)
		return false
	}
	b := strings.builder_make()
	fmt.sbprintf(
		&b,
		`{{"valid":true,"session":%d,"last":%d,"chain":"%s","ak":"%s","reset_count":%d,"restart_count":%d,"firmware_version":"%016x","pcrs":{{`,
		result.session, result.last, result.chain, result.ak, result.reset_count, result.restart_count, result.firmware_version,
	)
	// Keyed by register number, since a TPM need not have all of them.
	next := 0
	for index in 0 ..< uint(32) {
		if result.pcr_mask >> index & 1 == 0 {
			continue
		}
		fmt.sbprintf(&b, `%s"%d":"%s"`, "," if next > 0 else "", index, result.pcrs[next])
		next += 1
	}
	strings.write_string(&b, "},")
	evidence.write_ek_check(&b, ek)
	if boot, given := boot.?; given {
		strings.write_byte(&b, ',')
		evidence.write_boot(&b, boot)
	}
	strings.write_byte(&b, '}')
	fmt.println(strings.to_string(b))
	return true
}

parse_decimal :: proc(text: string) -> (value: u64, ok: bool) {
	if len(text) == 0 || len(text) > 19 {
		return 0, false
	}
	for ch in transmute([]u8)text {
		if ch < '0' || ch > '9' {
			return 0, false
		}
		value = value * 10 + u64(ch - '0')
	}
	return value, true
}

// Prints a challenge for the TPM with the EK and AK the options give, and
// the answer to expect.
make_challenge :: proc(options: ^map[string]string) -> ! {
	ak_text, has_ak := take_option(options, "ak")
	ek_text, has_ek := take_option(options, "ek")
	if !has_ak || !has_ek || len(options^) != 0 {
		usage()
	}
	ak: [evidence.AK_SIZE]u8
	ek := make([]u8, len(ek_text) / 2)
	if !evidence.from_hex(ak_text, ak[:]) || ak[0] != 0x04 {
		fmt.println(`{"valid":false,"problem":"malformed ak"}`)
		os.exit(1)
	}
	if !evidence.from_hex(ek_text, ek) {
		fmt.println(`{"valid":false,"problem":"malformed endorsement key"}`)
		os.exit(1)
	}
	secret: [evidence.CREDENTIAL_SECRET_SIZE]u8
	crypto.rand_bytes(secret[:])
	challenge, problem := evidence.make_credential(ek, evidence.ak_name(ak[:]), secret[:])
	if problem != "" {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, problem)
		os.exit(1)
	}
	fmt.printfln(`{{"challenge":"%s","answer":"%s"}}`, evidence.to_hex(challenge), evidence.to_hex(secret[:]))
	os.exit(0)
}

// Checks lacd's reply to a challenge, on standard input, against the answer.
check_activation :: proc(options: ^map[string]string) -> ! {
	answer_text, has_answer := take_option(options, "answer")
	if !has_answer || len(options^) != 0 {
		usage()
	}
	answer := make([]u8, len(answer_text) / 2)
	if len(answer) == 0 || !evidence.from_hex(answer_text, answer) {
		usage()
	}
	input, err := os.read_entire_file(os.stdin, context.allocator)
	if err != nil || len(input) > MAX_INPUT {
		fmt.eprintln("lac-verify: cannot read the input")
		os.exit(2)
	}
	valid, problem := evidence.check_activation(string(input), answer)
	if !valid {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, problem)
		os.exit(1)
	}
	fmt.println(`{"valid":true}`)
	os.exit(0)
}

usage :: proc() -> ! {
	fmt.eprintln("usage: lac-verify report --nonce <nonce> [--after <number>] [--key <key>] [--chain <chain>]")
	fmt.eprintln("                         [--checkpoint <last>:<chain>] [--require iommu] < report")
	fmt.eprintln("       lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] [--event-log <file>]")
	fmt.eprintln("                         [--ek-roots <directory>] [--ek-roots-add <directory>] [--ek-cert <file>]")
	fmt.eprintln("                         [--crl <file or directory>]")
	fmt.eprintln("                         < attestation")
	fmt.eprintln("       lac-verify challenge --ak <tpm key> --ek <endorsement key>")
	fmt.eprintln("       lac-verify activation --answer <answer> < reply")
	os.exit(2)
}
