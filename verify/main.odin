// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lac-verify checks what a game passed on from lacd. It runs wherever the
// judging is done, which is not the machine being judged, and it needs
// nothing but its input and, if the caller wants, a file of its own: no
// network. Without --state, whoever calls it remembers, between calls, the
// key, the last record number and the chain value it printed, and hands
// them back the next time.
//
//   lac-verify report --nonce N [--after A] [--key K] [--chain C]
//                     [--require R,...] < report
//   lac-verify attest --nonce N --key K [--ak A] [--event-log F]
//                     [--ek-roots D] [--ek-cert C] < attestation
//   lac-verify challenge --ak A --ek E
//   lac-verify activation --answer S < reply
//
// With --state F, lac-verify keeps that in the file F instead, one per game
// being followed, and hands out the nonces itself:
//
//   lac-verify nonce --state F
//   lac-verify report --state F [--require R,...] < report
//   lac-verify attest --state F [--event-log F] [--ek-roots D]
//                     [--ek-cert C] < attestation
//   lac-verify challenge --state F
//   lac-verify activation --state F < reply
//
// "nonce" prints {"nonce":"<hex>","after":<number>}: what to ask the game
// for. A report or attestation is then valid only if it answers a nonce
// the state handed out, not too long ago and not used before. A report must
// continue the last one checked with the state; one from a new run of lacd
// (a new key) or a new session is valid if it starts at the beginning of its
// log, and the verdict says, as "restarted" or "new_session", what was
// followed before. A report's verdict also says, as "heartbeat", what the
// heartbeats seen so far show. Attestations, challenges and activations
// take the keys from the state, and the verdict of an attestation says
// whether its TPM key answered a challenge before. Other calls on the same
// file wait for one to finish; see state_file.odin and evidence/state.odin.
//
// It prints one line of JSON saying whether the input is valid, followed for
// a valid report by the records it carried. Exit status 0 means valid.
//
// --require names what the machine must show besides a valid report; see
// evidence/requirements.odin. "heartbeat" needs --state. The first line then also lists, as "unmet",
// the ones this report shows unmet, and if there are any the exit status is
// 3. The report is still valid, and its key and chain are still the ones to
// pass next time.
//
// --event-log names a file holding the pieces of the TPM event log that
// "lac eventlog" or lac_event_log() gave. A valid attestation's verdict then
// also says, as "boot", which registers the log replays to and what it says
// about the boot; see evidence/eventlog.odin. A log that does not replay, or
// cannot be read, leaves the attestation valid and says so there.
//
// A valid attestation's verdict also says, as "ek", whether the TPM's
// endorsement key has a certificate from a TPM maker; see evidence/ek.odin.
// The makers' authorities it checks against are built in (ekroots/);
// --ek-roots names a directory of certificates to use instead, DER or PEM,
// those that issued themselves as roots. --ek-cert names a file with the EK
// certificate, for a TPM that does not hold its own. Either way, the
// attestation stays valid if the check fails.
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
	case "nonce", "report", "attest", "challenge", "activation":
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
	if state_path, stateful := take_option(&options, "state"); stateful {
		with_state(args[0], state_path, &options)
	}
	switch args[0] {
	case "nonce":
		usage()
	case "challenge":
		make_challenge(&options)
	case "activation":
		check_activation(&options)
	}
	nonce, has_nonce := take_option(&options, "nonce")
	if !has_nonce {
		usage()
	}

	input := read_input()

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
		required, has_require := take_requirements(&options)
		if .Heartbeat in required {
			fmt.eprintln("lac-verify: --require heartbeat needs --state")
			os.exit(2)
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
		sources := take_sources(&options)
		if !has_key || len(options) != 0 {
			usage()
		}
		result := evidence.verify_attestation(string(input), expected)
		boot: Maybe(evidence.Boot)
		ek: evidence.Ek_Check
		if result.valid {
			boot, ek = check_boot_and_ek(result, sources)
		}
		valid = print_attestation(result, boot, ek)
	}
	os.exit(0 if valid else 1)
}

read_input :: proc() -> []u8 {
	input, err := os.read_entire_file(os.stdin, context.allocator)
	if err != nil || len(input) > MAX_INPUT {
		fmt.eprintln("lac-verify: cannot read the input")
		os.exit(2)
	}
	return input
}

take_requirements :: proc(options: ^map[string]string) -> (required: evidence.Requirements, given: bool) {
	text: string
	if text, given = take_option(options, "require"); given {
		ok: bool
		if required, ok = evidence.parse_requirements(text); !ok {
			usage()
		}
	}
	return
}

// Where an attestation's event log and EK certificates are checked from.
Sources :: struct {
	log_path, roots_path, cert_path: string,
	has_log, has_roots, has_cert:    bool,
}

take_sources :: proc(options: ^map[string]string) -> (sources: Sources) {
	sources.log_path, sources.has_log = take_option(options, "event-log")
	sources.roots_path, sources.has_roots = take_option(options, "ek-roots")
	sources.cert_path, sources.has_cert = take_option(options, "ek-cert")
	return
}

// What a valid attestation's event log and EK certificate say.
check_boot_and_ek :: proc(result: evidence.Attestation, sources: Sources) -> (boot: Maybe(evidence.Boot), ek: evidence.Ek_Check) {
	if sources.has_log {
		boot = read_boot(sources.log_path, result)
	}
	store := ekroots.bundled()
	if sources.has_roots {
		problem: string
		if store, problem = ekroots.from_directory(sources.roots_path); problem != "" {
			fmt.eprintfln("lac-verify: %s", problem)
			os.exit(2)
		}
	}
	extra: []u8
	if sources.has_cert {
		extra = read_certificate(sources.cert_path)
	}
	ek = evidence.check_ek(result.ek, result.ek_chain, extra, &store)
	return
}

take_option :: proc(options: ^map[string]string, name: string) -> (value: string, given: bool) {
	value, given = options[name]
	delete_key(options, name)
	return
}

// `unmet` is nil if nothing was required. `facts` is added to the verdict
// before "unmet".
print_report :: proc(report: evidence.Report, unmet: Maybe(evidence.Requirements), facts := "") -> bool {
	if !report.valid {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, report.problem)
		return false
	}
	b := strings.builder_make()
	fmt.sbprintf(
		&b,
		`{{"valid":true,"session":%d,"first":%d,"last":%d,"latest":%d,"lost":%d,"continuous":%v,"key":"%s","chain":"%s"`,
		report.session, report.first, report.last, report.latest, report.lost, report.continuous,
		report.key, report.chain,
	)
	strings.write_string(&b, facts)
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

// What the event log in the file at `path` says, replayed against the
// registers `result` quoted.
read_boot :: proc(path: string, result: evidence.Attestation) -> evidence.Boot {
	text, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		fmt.eprintfln("lac-verify: cannot read %s", path)
		os.exit(2)
	}
	if len(text) > 3 * evidence.MAX_EVENT_LOG {
		return {problem = "too large"}
	}
	log, problem := evidence.assemble_event_log(string(text))
	if problem != "" {
		return {problem = problem}
	}
	return evidence.read_boot(log, result.pcr_mask, result.pcr_values)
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

// `boot` is nil if no event log was given. `facts` is added to the verdict.
print_attestation :: proc(
	result: evidence.Attestation,
	boot: Maybe(evidence.Boot),
	ek: evidence.Ek_Check,
	facts := "",
) -> bool {
	if !result.valid {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, result.problem)
		return false
	}
	b := strings.builder_make()
	fmt.sbprintf(
		&b,
		`{{"valid":true,"ak":"%s","reset_count":%d,"restart_count":%d,"firmware_version":"%016x","pcrs":{{`,
		result.ak, result.reset_count, result.restart_count, result.firmware_version,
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
	strings.write_string(&b, facts)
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
	challenge, answer := build_challenge(ak_text, ek_text)
	fmt.printfln(`{{"challenge":"%s","answer":"%s"}}`, challenge, answer)
	os.exit(0)
}

// A challenge for the TPM with this AK and EK, and its answer, in hex.
build_challenge :: proc(ak_text, ek_text: string) -> (challenge_hex, answer_hex: string) {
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
	return evidence.to_hex(challenge), evidence.to_hex(secret[:])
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
	input := read_input()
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
	fmt.eprintln("                         [--require iommu] < report")
	fmt.eprintln("       lac-verify report --state <file> [--require iommu,heartbeat] < report")
	fmt.eprintln("       lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] [--event-log <file>]")
	fmt.eprintln("                         [--ek-roots <directory>] [--ek-cert <file>] < attestation")
	fmt.eprintln("       lac-verify attest --state <file> [--event-log <file>] [--ek-roots <directory>]")
	fmt.eprintln("                         [--ek-cert <file>] < attestation")
	fmt.eprintln("       lac-verify challenge --ak <tpm key> --ek <endorsement key>")
	fmt.eprintln("       lac-verify challenge --state <file>")
	fmt.eprintln("       lac-verify activation --answer <answer> < reply")
	fmt.eprintln("       lac-verify activation --state <file> < reply")
	fmt.eprintln("       lac-verify nonce --state <file>")
	os.exit(2)
}
