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
//                     [--checkpoint L:C] [--require R,...] < report
//   lac-verify attest --nonce N --key K [--ak A] [--event-log F]
//                     [--certificates F] [--ek-roots D] [--ek-roots-add D]
//                     [--ek-cert C] [--ek-chain L] [--crl L]
//                     [--require R,...] < attestation
//   lac-verify challenge --ak A --ek E
//   lac-verify activation --answer S [--ak A --ek E] < reply
//   lac-verify ek-url --ek E
//   lac-verify ek-url --cert C
//
// With --state F, lac-verify keeps that in the file F instead, one per game
// being followed, and hands out the nonces itself:
//
//   lac-verify nonce --state F
//   lac-verify report --state F [--require R,...] < report
//   lac-verify attest --state F [--event-log F] [--certificates F]
//                     [--ek-roots D] [--ek-roots-add D] [--ek-cert C]
//                     [--ek-chain L] [--crl L] [--require R,...] < attestation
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
// whether a challenge for its TPM key and EK was answered before. Other
// calls on the same file wait for one to finish; see state_file.odin and
// evidence/state.odin.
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
// it again. With --state, the state keeps an attestation's checkpoint and
// the next reports are checked against it until one reaches it.
//
// --require names what the machine must show besides a valid report; see
// evidence/requirements.odin; "heartbeat" needs --state. The first line
// then also lists, as "unmet", the ones this report shows unmet, and if
// there are any the exit status is 3. The report is still valid, and its key and chain are still the ones to
// pass next time.
//
// For "attest", --require names registers the quote must cover ("pcrs")
// or the event log must replay ("replayed", which needs --event-log); see
// evidence.parse_attestation_requirements. A valid attestation may cover
// any registers, even none; without --require, lac-verify does not look.
// "unmet" and the exit status 3 are as for reports.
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
// The attestation carries the certificates the TPM holds for its EKs.
// --certificates names a file holding the pieces of the further
// certificates "lac certificates" or lac_certificates() gave: those of the
// TPM's chain, and those the machine keeps outside the TPM. If they cannot
// be put together, the check is made without them, and "ek" says so as
// "certificates_problem"; if they can, "ek" says as "certificates_given"
// which lists there were pieces of. See evidence/certificates.odin.
// The makers' authorities it checks against are built in (ekroots/);
// --ek-roots names a directory of certificates to use instead, DER or PEM,
// those that issued themselves as roots; --ek-roots-add names one to check
// against as well, for an authority newer than the built-in ones. The
// verdict's "roots_as_of" says how old the built-in ones are, where they
// were used. --ek-cert names a file with the EK
// certificate, for a TPM that does not hold its own, and --ek-chain a file
// or directory of further certificates of its chain the receiver fetched:
// these count only as links between the EK certificate and a root, never as
// roots, so they can come from anywhere. The machine can send both along
// itself (lac-ek-fetch), and "ek-url" prints where the makers that hand
// them out online have them; see ek_url.odin. --crl names a file of
// certificate revocation lists, or a directory of them, DER or PEM, from the
// makers' authorities; without it, whether the certificate was revoked is
// "unknown". Either way, the attestation stays valid if the check fails.
// The files these flags and --event-log name are read before the
// attestation is checked: one that cannot be read is status 2, with no
// verdict and the state untouched, whatever the attestation. What a file
// that can be read says (an event log, the pieces of --certificates) is
// judged in the verdict.
//
// A verified EK says that a TPM maker made a TPM with that key, not that it
// is the TPM whose key (the AK) signed the attestation. "challenge" makes a
// challenge that only a TPM holding both can answer, from the "ak" and the
// "ek" "public" of an attestation's verdict, and prints
// {"challenge":"<hex>","answer":"<hex>"}. The challenge goes to the game,
// which has lacd answer it ("lac activate" or lac_activate()); the answer
// is kept, and "activation" checks lacd's reply against it. See
// evidence/credential.odin. An activation counts for that AK and that EK
// only: the machine sends the EK unsigned, and could send another TPM's
// with the same AK. The receiver passes "activation" the "ak" and "ek"
// "public" of the attestation it is about to trust, with --ak and --ek;
// the answer says which AK and EK its challenge was made for
// (evidence.answer_is_for), and if they are others the activation is not
// valid. A valid one's verdict then names them, and the EK's "id". With
// --state, lac-verify keeps and compares them itself.
//
// "ek-url --ek" prints where AMD and Intel, which hand out their firmware
// TPMs' EK certificates online, would have the certificate for an EK, from
// the "ek" "public" of a verdict: {"amd":"<url>","intel":"<url>"}. The
// receiver fetches them itself (the other maker's address finds nothing)
// and passes what it got with --ek-cert. "ek-url --cert" prints where a
// certificate says its issuer's certificate is, {"issuers":["<url>",...]},
// to fetch for --ek-chain. See evidence/ek_url.odin.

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
	case "nonce", "report", "attest", "challenge", "activation", "ek-url":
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
	case "ek-url":
		print_ek_urls(&options)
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
		if last, chain, given := take_checkpoint(&options); given {
			expected.checkpoint_last, expected.checkpoint_chain = last, chain
		}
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
		required, has_require := take_attestation_requirements(&options, sources)
		if !has_key || len(options) != 0 {
			usage()
		}
		loaded := load_sources(sources)
		result := evidence.verify_attestation(string(input), expected)
		boot: Maybe(evidence.Boot)
		ek: evidence.Ek_Check
		unmet: evidence.Attestation_Requirements
		if result.valid {
			boot, ek = check_boot_and_ek(result, &loaded)
			unmet = attestation_unmet(result, boot, required)
		}
		valid = print_attestation(result, boot, ek, unmet = unmet if has_require else nil)
		if valid && unmet != {} {
			os.exit(3)
		}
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

// --require for an attestation. "replayed" needs the event log.
take_attestation_requirements :: proc(
	options: ^map[string]string,
	sources: Sources,
) -> (
	required: evidence.Attestation_Required,
	given: bool,
) {
	text: string
	if text, given = take_option(options, "require"); !given {
		return
	}
	ok: bool
	if required, ok = evidence.parse_attestation_requirements(text); !ok {
		usage()
	}
	if required[.Replayed] != 0 && !sources.has_log {
		fmt.eprintln("lac-verify: --require replayed needs --event-log")
		os.exit(2)
	}
	return
}

// The requirements a valid attestation leaves unmet, given what its event
// log said.
attestation_unmet :: proc(
	result: evidence.Attestation,
	boot: Maybe(evidence.Boot),
	required: evidence.Attestation_Required,
) -> evidence.Attestation_Requirements {
	replayed: u32
	if boot, given := boot.?; given {
		replayed = boot.replayed
	}
	return evidence.unmet_attestation_requirements(result.pcr_mask, replayed, required)
}

// --checkpoint <last>:<chain>, from an attestation's verdict.
take_checkpoint :: proc(options: ^map[string]string) -> (last: u64, chain: string, given: bool) {
	text: string
	if text, given = take_option(options, "checkpoint"); !given {
		return
	}
	last_text: string
	last_text, _, chain = strings.partition(text, ":")
	digest: evidence.Digest
	ok: bool
	last, ok = parse_decimal(last_text)
	if !ok || !evidence.from_hex(chain, digest[:]) {
		usage()
	}
	return
}

// Where an attestation's event log, EK certificates and revocation lists
// are checked from.
Sources :: struct {
	log_path, certificates_path, roots_path, added_path, cert_path, chain_path, crl_path: string,
	has_log, has_certificates, has_roots, has_added, has_cert, has_chain, has_crl:       bool,
}

take_sources :: proc(options: ^map[string]string) -> (sources: Sources) {
	sources.log_path, sources.has_log = take_option(options, "event-log")
	sources.certificates_path, sources.has_certificates = take_option(options, "certificates")
	sources.roots_path, sources.has_roots = take_option(options, "ek-roots")
	sources.added_path, sources.has_added = take_option(options, "ek-roots-add")
	sources.cert_path, sources.has_cert = take_option(options, "ek-cert")
	sources.chain_path, sources.has_chain = take_option(options, "ek-chain")
	sources.crl_path, sources.has_crl = take_option(options, "crl")
	return
}

// What the sources say, read before the attestation is checked: a source
// that cannot be read stops lac-verify (status 2) before any verdict, and
// before the state is touched, whatever the attestation.
Loaded_Sources :: struct {
	// The event log file, nil if none was named.
	log:                  []u8,
	store:                evidence.Trust_Store,
	bundled:              bool,
	// The TPM's chain, from --certificates; the certificates the machine
	// keeps and those the receiver gave are in extra.
	chain:                [][]u8,
	extra:                evidence.Ek_Extra,
	// Why the lists --certificates names could not be put together, and
	// which lists it had, if they could. A file that can be read but not
	// put together is said in the verdict, not status 2.
	certificates_problem: string,
	certificates_given:   Maybe(bit_set[evidence.Certificate_List]),
}

load_sources :: proc(sources: Sources) -> (loaded: Loaded_Sources) {
	if sources.has_log {
		err: os.Error
		if loaded.log, err = os.read_entire_file(sources.log_path, context.allocator); err != nil {
			fmt.eprintfln("lac-verify: cannot read %s", sources.log_path)
			os.exit(2)
		}
	}
	loaded.bundled = !sources.has_roots
	loaded.store = ekroots.bundled()
	if sources.has_roots {
		problem: string
		if loaded.store, problem = ekroots.from_directory(sources.roots_path); problem != "" {
			fmt.eprintfln("lac-verify: %s", problem)
			os.exit(2)
		}
	}
	if sources.has_added {
		if problem := ekroots.add_directory(&loaded.store, sources.added_path); problem != "" {
			fmt.eprintfln("lac-verify: %s", problem)
			os.exit(2)
		}
	}
	if sources.has_crl {
		if problem := ekroots.add_crls(&loaded.store, sources.crl_path); problem != "" {
			fmt.eprintfln("lac-verify: %s", problem)
			os.exit(2)
		}
	}
	if sources.has_certificates {
		lists: [evidence.Certificate_List][][]u8
		given: bit_set[evidence.Certificate_List]
		lists, given, loaded.certificates_problem = read_certificates(sources.certificates_path)
		if loaded.certificates_problem == "" {
			loaded.certificates_given = given
		}
		loaded.chain = lists[.Chain]
		loaded.extra.supplied = lists[.Supplied]
		loaded.extra.supplied_chain = lists[.Supplied_Chain]
	}
	if sources.has_cert {
		loaded.extra.receiver = read_certificate(sources.cert_path)
	}
	if sources.has_chain {
		problem: string
		if loaded.extra.receiver_chain, problem = ekroots.read_chain(sources.chain_path); problem != "" {
			fmt.eprintfln("lac-verify: %s", problem)
			os.exit(2)
		}
	}
	return
}

// What a valid attestation's event log and EK certificate say.
check_boot_and_ek :: proc(
	result: evidence.Attestation,
	loaded: ^Loaded_Sources,
) -> (
	boot: Maybe(evidence.Boot),
	ek: evidence.Ek_Check,
) {
	if loaded.log != nil {
		boot = read_boot(loaded.log, result)
	}
	ek = evidence.check_ek(result.ek, loaded.chain, loaded.extra, &loaded.store)
	if loaded.bundled {
		ek.roots_as_of = ekroots.as_of()
	}
	ek.certificates_problem = loaded.certificates_problem
	ek.certificates_given = loaded.certificates_given
	return
}

// The lists of certificates in the file at `path`, put together from the
// pieces lacd sent, and which lists there were pieces of; none if they
// cannot be, and why.
read_certificates :: proc(
	path: string,
) -> (
	lists: [evidence.Certificate_List][][]u8,
	given: bit_set[evidence.Certificate_List],
	problem: string,
) {
	text, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		fmt.eprintfln("lac-verify: cannot read %s", path)
		os.exit(2)
	}
	// In hex, with the rest of each piece.
	if len(text) > 3 * len(evidence.Certificate_List) * evidence.MAX_CERTIFICATE_LIST {
		return {}, {}, "too large"
	}
	lists, given, problem = evidence.assemble_certificates(string(text))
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
		`{{"valid":true,"session":%d,"first":%d,"last":%d,"latest":%d,"lost":%d,"continuous":%v,"checkpoint":%v,"key":"%s","chain":"%s","uptime_ns":%d`,
		report.session, report.first, report.last, report.latest, report.lost, report.continuous,
		report.checkpoint, report.key, report.chain, report.uptime_ns,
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

// What the event logs in `text`, a file's contents, say, replayed against
// the registers `result` quoted. The firmware's log must be there; systemd's
// and IMA's are used as far as the attestation says they were when it was
// made.
read_boot :: proc(text: []u8, result: evidence.Attestation) -> evidence.Boot {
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

// A certificate from a file: DER, PEM, or as Intel's address answers it
// (evidence.certificate_from_response). Anything else is passed on as it
// is, for the check to find it not readable.
read_certificate :: proc(path: string) -> []u8 {
	data, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		fmt.eprintfln("lac-verify: cannot read %s", path)
		os.exit(2)
	}
	if certificate := evidence.certificate_from_response(data); certificate != nil {
		return certificate
	}
	return data
}

// Prints where the makers would have the certificate for the EK --ek gives,
// or where the certificate in the file --cert names says its issuer's is.
print_ek_urls :: proc(options: ^map[string]string) -> ! {
	ek_text, has_ek := take_option(options, "ek")
	cert_path, has_cert := take_option(options, "cert")
	if has_ek == has_cert || len(options^) != 0 {
		usage()
	}
	if has_cert {
		b := strings.builder_make()
		strings.write_string(&b, `{"issuers":[`)
		for url, i in evidence.ca_issuers(read_certificate(cert_path)) {
			fmt.sbprintf(&b, `%s"%s"`, "," if i > 0 else "", url)
		}
		strings.write_string(&b, "]}")
		fmt.println(strings.to_string(b))
		os.exit(0)
	}
	public := make([]u8, len(ek_text) / 2)
	amd, intel: string
	ok := evidence.from_hex(ek_text, public)
	if ok {
		amd, intel, ok = evidence.ek_certificate_urls(public)
	}
	if !ok {
		fmt.println(`{"valid":false,"problem":"malformed endorsement key"}`)
		os.exit(1)
	}
	b := strings.builder_make()
	evidence.write_ek_urls(&b, amd, intel)
	fmt.println(strings.to_string(b))
	os.exit(0)
}

// `boot` is nil if no event log was given. `facts` is added to the verdict
// before "unmet"; `unmet` is nil if nothing was required.
print_attestation :: proc(
	result: evidence.Attestation,
	boot: Maybe(evidence.Boot),
	ek: evidence.Ek_Check,
	facts := "",
	unmet: Maybe(evidence.Attestation_Requirements) = nil,
) -> bool {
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
	strings.write_string(&b, facts)
	if unmet, required := unmet.?; required {
		strings.write_string(&b, `,"unmet":[`)
		count := 0
		for requirement in unmet {
			fmt.sbprintf(&b, `%s"%s"`, "," if count > 0 else "", evidence.ATTESTATION_REQUIREMENT_NAMES[requirement])
			count += 1
		}
		strings.write_byte(&b, ']')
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
	secret := evidence.challenge_secret(ak[:], ek)
	challenge, problem := evidence.make_credential(ek, evidence.ak_name(ak[:]), secret)
	if problem != "" {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, problem)
		os.exit(1)
	}
	return evidence.to_hex(challenge), evidence.to_hex(secret)
}

// Checks lacd's reply to a challenge, on standard input, against the answer,
// and, with --ak and --ek, that the answer is for that AK and EK.
check_activation :: proc(options: ^map[string]string) -> ! {
	answer_text, has_answer := take_option(options, "answer")
	ak_text, has_ak := take_option(options, "ak")
	ek_text, has_ek := take_option(options, "ek")
	if !has_answer || has_ak != has_ek || len(options^) != 0 {
		usage()
	}
	answer := make([]u8, len(answer_text) / 2)
	if len(answer) == 0 || !evidence.from_hex(answer_text, answer) {
		usage()
	}
	ak: [evidence.AK_SIZE]u8
	ek := make([]u8, len(ek_text) / 2)
	if has_ak {
		if !evidence.from_hex(ak_text, ak[:]) || ak[0] != 0x04 {
			fmt.println(`{"valid":false,"problem":"malformed ak"}`)
			os.exit(1)
		}
		if len(ek) == 0 || !evidence.from_hex(ek_text, ek) {
			fmt.println(`{"valid":false,"problem":"malformed endorsement key"}`)
			os.exit(1)
		}
	}
	input := read_input()
	valid, problem := evidence.check_activation(string(input), answer)
	if !valid {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, problem)
		os.exit(1)
	}
	if !has_ak {
		fmt.println(`{"valid":true}`)
		os.exit(0)
	}
	// The reply names neither key, only the secret; the answer says which
	// AK and EK its challenge was made for.
	if !evidence.answer_is_for(answer, ak[:], ek) {
		fmt.println(`{"valid":false,"problem":"answer is not for this ak and endorsement key"}`)
		os.exit(1)
	}
	id := evidence.ek_id(ek)
	fmt.printfln(
		`{{"valid":true,"ak":"%s","ek":{{"public":"%s","id":%s}}}}`,
		evidence.to_hex(ak[:]), evidence.to_hex(ek), fmt.tprintf(`"%s"`, id) if id != "" else "null",
	)
	os.exit(0)
}

usage :: proc() -> ! {
	fmt.eprintln("usage: lac-verify report --nonce <nonce> [--after <number>] [--key <key>] [--chain <chain>]")
	fmt.eprintln("                         [--checkpoint <last>:<chain>] [--require iommu,no-drops] < report")
	fmt.eprintln("       lac-verify report --state <file> [--require iommu,heartbeat,no-drops] < report")
	fmt.eprintln("       lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] [--event-log <file>]")
	fmt.eprintln("                         [--certificates <file>] [--ek-roots <directory>] [--ek-roots-add <directory>]")
	fmt.eprintln("                         [--ek-cert <file>] [--ek-chain <file or directory>] [--crl <file or directory>]")
	fmt.eprintln("                         [--require pcrs[=<registers>],replayed[=<registers>]] < attestation")
	fmt.eprintln("       lac-verify attest --state <file> [--event-log <file>] [--certificates <file>]")
	fmt.eprintln("                         [--ek-roots <directory>] [--ek-roots-add <directory>] [--ek-cert <file>]")
	fmt.eprintln("                         [--ek-chain <file or directory>] [--crl <file or directory>]")
	fmt.eprintln("                         [--require pcrs[=<registers>],replayed[=<registers>]] < attestation")
	fmt.eprintln("       lac-verify challenge --ak <tpm key> --ek <endorsement key>")
	fmt.eprintln("       lac-verify challenge --state <file>")
	fmt.eprintln("       lac-verify activation --answer <answer> [--ak <tpm key> --ek <endorsement key>] < reply")
	fmt.eprintln("       lac-verify activation --state <file> < reply")
	fmt.eprintln("       lac-verify nonce --state <file>")
	fmt.eprintln("       lac-verify ek-url --ek <endorsement key>")
	fmt.eprintln("       lac-verify ek-url --cert <file>")
	os.exit(2)
}
