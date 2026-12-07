// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lac-verify checks what a game passed on from lacd. It runs wherever the
// judging is done, which is not the machine being judged, and it needs
// nothing but its input: no network, no state of its own. Whoever calls it
// remembers, between calls, the key, the last record number and the chain
// value it printed, and hands them back the next time.
//
//   lac-verify report --nonce N [--after A] [--key K] [--chain C]
//                     [--require R,...] < report
//   lac-verify attest --nonce N --key K [--ak A] [--event-log F]
//                     [--ek-roots D] [--ek-cert C] < attestation
//
// It prints one line of JSON saying whether the input is valid, followed for
// a valid report by the records it carried. Exit status 0 means valid.
//
// --require names what the machine must show besides a valid report; see
// evidence/requirements.odin. The first line then also lists, as "unmet",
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
	if len(args) < 1 || (args[0] != "report" && args[0] != "attest") {
		usage()
	}
	options := make(map[string]string)
	for i := 1; i < len(args); i += 2 {
		if i + 1 >= len(args) || !strings.has_prefix(args[i], "--") {
			usage()
		}
		options[args[i][2:]] = args[i + 1]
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
		cert_path, has_cert := take_option(&options, "ek-cert")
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
			extra: []u8
			if has_cert {
				extra = read_certificate(cert_path)
			}
			ek = evidence.check_ek(result.ek, result.ek_chain, extra, &store)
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
		`{{"valid":true,"session":%d,"first":%d,"last":%d,"latest":%d,"lost":%d,"continuous":%v,"key":"%s","chain":"%s"`,
		report.session, report.first, report.last, report.latest, report.lost, report.continuous,
		report.key, report.chain,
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

// `boot` is nil if no event log was given.
print_attestation :: proc(result: evidence.Attestation, boot: Maybe(evidence.Boot), ek: evidence.Ek_Check) -> bool {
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

usage :: proc() -> ! {
	fmt.eprintln("usage: lac-verify report --nonce <nonce> [--after <number>] [--key <key>] [--chain <chain>]")
	fmt.eprintln("                         [--require iommu] < report")
	fmt.eprintln("       lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] [--event-log <file>]")
	fmt.eprintln("                         [--ek-roots <directory>] [--ek-cert <file>] < attestation")
	os.exit(2)
}
