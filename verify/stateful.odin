// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The commands with --state; see the top of main.odin.

import "core:crypto"
import "core:fmt"
import "core:os"
import "core:strings"

import "../evidence"

NONCE_SIZE :: 16

with_state :: proc(command: string, path: string, options: ^map[string]string) -> ! {
	switch command {
	case "nonce":
		if len(options^) != 0 {
			usage()
		}
		locked := lock_state(path)
		random: [NONCE_SIZE]u8
		crypto.rand_bytes(random[:])
		nonce := evidence.to_hex(random[:])
		evidence.state_issue_nonce(&locked.state, nonce, now())
		save_state(&locked)
		fmt.printfln(`{{"nonce":"%s","after":%d}}`, nonce, locked.state.last)
		os.exit(0)
	case "report":
		report_with_state(path, options)
	case "attest":
		attest_with_state(path, options)
	case "challenge":
		challenge_with_state(path, options)
	case "activation":
		activation_with_state(path, options)
	}
	usage()
}

// A flag that says something the state also says must say the same.
@(private = "file")
agrees :: proc(options: ^map[string]string, name: string, value: string) {
	if given, has := take_option(options, name); has && given != value {
		fmt.eprintfln("lac-verify: --%s %s, but the state has %q", name, given, value)
		os.exit(2)
	}
}

@(private = "file")
report_with_state :: proc(path: string, options: ^map[string]string) -> ! {
	nonce, _ := take_option(options, "nonce")
	required, has_require := take_requirements(options)
	locked := lock_state(path)
	agrees(options, "after", fmt.tprint(locked.state.last))
	agrees(options, "key", locked.state.key)
	agrees(options, "chain", locked.state.chain)
	if len(options^) != 0 {
		usage()
	}
	input := read_input()
	result := evidence.check_report(&locked.state, string(input), nonce, required, now())
	if !result.valid {
		if result.key != "" {
			fmt.printfln(
				`{{"valid":false,"problem":"%s","previous_key":"%s","key":"%s"}}`,
				result.problem, result.previous_key, result.key,
			)
		} else {
			fmt.printfln(`{{"valid":false,"problem":"%s"}}`, result.problem)
		}
		os.exit(1)
	}
	save_state(&locked)
	facts := strings.builder_make()
	evidence.write_state_facts(&facts, result)
	print_report(result.report, result.unmet if has_require else nil, strings.to_string(facts))
	os.exit(3 if result.unmet != {} else 0)
}

@(private = "file")
attest_with_state :: proc(path: string, options: ^map[string]string) -> ! {
	nonce, _ := take_option(options, "nonce")
	sources := take_sources(options)
	required, has_require := take_attestation_requirements(options, sources)
	loaded := load_sources(sources)
	locked := lock_state(path)
	agrees(options, "key", locked.state.key)
	if locked.state.ak != "" {
		agrees(options, "ak", locked.state.ak)
	}
	if len(options^) != 0 {
		usage()
	}
	input := read_input()
	result := evidence.check_attestation(&locked.state, string(input), nonce, now())
	if !result.valid {
		print_attestation(result, nil, {})
		os.exit(1)
	}
	boot, ek := check_boot_and_ek(result, &loaded)
	unmet := attestation_unmet(result, boot, required)
	evidence.state_record_ek(&locked.state, &result, ek)
	save_state(&locked)
	facts := strings.builder_make()
	evidence.write_attestation_facts(&facts, result)
	print_attestation(result, boot, ek, strings.to_string(facts), unmet if has_require else nil)
	os.exit(3 if unmet != {} else 0)
}

@(private = "file")
challenge_with_state :: proc(path: string, options: ^map[string]string) -> ! {
	locked := lock_state(path)
	agrees(options, "ak", locked.state.ak)
	agrees(options, "ek", locked.state.ek_public)
	if len(options^) != 0 {
		usage()
	}
	if locked.state.ak == "" || locked.state.ek_public == "" {
		fmt.println(`{"valid":false,"problem":"no attestation with an endorsement key checked yet"}`)
		os.exit(1)
	}
	challenge, answer := build_challenge(locked.state.ak, locked.state.ek_public)
	evidence.state_issue_challenge(&locked.state, answer, now())
	save_state(&locked)
	fmt.printfln(`{{"challenge":"%s"}}`, challenge)
	os.exit(0)
}

@(private = "file")
activation_with_state :: proc(path: string, options: ^map[string]string) -> ! {
	if len(options^) != 0 {
		usage()
	}
	locked := lock_state(path)
	input := read_input()
	ak, problem := evidence.check_state_activation(&locked.state, string(input), now())
	if problem != "" {
		fmt.printfln(`{{"valid":false,"problem":"%s"}}`, problem)
		os.exit(1)
	}
	save_state(&locked)
	fmt.printfln(`{{"valid":true,"ak":"%s"}}`, ak)
	os.exit(0)
}
