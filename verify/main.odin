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
//   lac-verify attest --nonce N --key K [--ak A] < attestation
//
// It prints one line of JSON saying whether the input is valid, followed for
// a valid report by the records it carried. Exit status 0 means valid.
//
// --require names what the machine must show besides a valid report; see
// evidence/requirements.odin. The first line then also lists, as "unmet",
// the ones this report shows unmet, and if there are any the exit status is
// 3. The report is still valid, and its key and chain are still the ones to
// pass next time.

import "core:fmt"
import "core:os"
import "core:strings"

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
		if !has_key || len(options) != 0 {
			usage()
		}
		valid = print_attestation(evidence.verify_attestation(string(input), expected))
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

print_attestation :: proc(result: evidence.Attestation) -> bool {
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
	strings.write_string(&b, "}}")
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
	fmt.eprintln("       lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] < attestation")
	os.exit(2)
}
