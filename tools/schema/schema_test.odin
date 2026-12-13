// SPDX-License-Identifier: AGPL-3.0-or-later
package schema

import "core:strings"
import "core:testing"

SCHEMAS := [?]struct {
	name, text: string,
} {
	{"record", #load("../../docs/schema/record.schema.json", string)},
	{"verdict-report", #load("../../docs/schema/verdict-report.schema.json", string)},
	{"verdict-attest", #load("../../docs/schema/verdict-attest.schema.json", string)},
	{"verdict-challenge", #load("../../docs/schema/verdict-challenge.schema.json", string)},
	{"verdict-activation", #load("../../docs/schema/verdict-activation.schema.json", string)},
	{"verdict-nonce", #load("../../docs/schema/verdict-nonce.schema.json", string)},
	{"verdict-ek-url", #load("../../docs/schema/verdict-ek-url.schema.json", string)},
	{"state", #load("../../docs/schema/state.schema.json", string)},
}

@(private = "file")
load_named :: proc(t: ^testing.T, name: string) -> (s: Schema) {
	for schema in SCHEMAS {
		if schema.name == name {
			problem: string
			s, problem = load(schema.text, context.temp_allocator)
			testing.expectf(t, problem == "", "%s: %s", name, problem)
			return
		}
	}
	testing.expectf(t, false, "no schema %s", name)
	return
}

// Fails unless `text` meets the schema in strict mode.
@(private = "file")
expect_valid :: proc(t: ^testing.T, s: ^Schema, text: string, loc := #caller_location) {
	why := validate_text(s, text, strict = true)
	testing.expectf(t, why == "", "%s: %s", text, why, loc = loc)
}

// Fails unless `text` fails the schema, in strict mode, with a reason that
// holds `reason`.
@(private = "file")
expect_invalid :: proc(t: ^testing.T, s: ^Schema, text: string, reason: string, loc := #caller_location) {
	why := validate_text(s, text, strict = true)
	testing.expectf(t, why != "" && strings.contains(why, reason), "%s: got %q, wanted %q", text, why, reason, loc = loc)
}

@(test)
every_schema_loads :: proc(t: ^testing.T) {
	for schema in SCHEMAS {
		load_named(t, schema.name)
	}
}

// Records as lacd prints them, one of each type and of some kinds of
// event, the way docs/records.md shows them.
@(private = "file")
GOOD_RECORDS := [?]string {
	`{"version":1,"type":"platform","secure_boot":true,"setup_mode":false,"lockdown":"integrity","tainted":0,"tainted_modules":[{"name":"vboxdrv","taint":"OE"}],"tpm_version":2,"iommu":{"units":["dmar0"],"groups":{"DMA-FQ":10,"identity":1},"passthrough":[{"device":"0000:00:09.0","id":"1234:11e8","class":"0x00ff00"}],"dma_protection":null},"db":["x509:0000000000000000000000000000000000000000000000000000000000000000","other:26c4c1c4505c924ac0a941f936934328"],"mok":[]}`,
	`{"version":1,"type":"platform","secure_boot":null,"setup_mode":null,"lockdown":null,"tainted":null,"tainted_modules":null,"tpm_version":null,"iommu":null,"db":null,"mok":null}`,
	`{"version":1,"type":"key","alg":"ed25519","key":"e104000000000000000000000000000000000000000000000000000000000000","in_tpm":false}`,
	`{"version":1,"type":"existing_bpf_prog","id":7,"prog_type":"cgroup_skb","prog_type_number":8,"attach_type":0,"name":"sd_fw_egress","uid":0,"loaded_boot_ns":2003}`,
	`{"version":1,"type":"existing_bpf_progs","listed":true,"count":3}`,
	`{"version":1,"type":"existing_bpf_progs","listed":false}`,
	`{"version":1,"type":"existing_module","name":"vxcan","taint":"","build_id":"f4bb98dbfaccf376d396eccf04a7e0fd1f9861b9","path":"/lib/modules/6.12.0/kernel/drivers/net/can/vxcan.ko.xz","sha256":"0000000000000000000000000000000000000000000000000000000000000000","build_id_matches":true}`,
	`{"version":1,"type":"existing_module","name":"x","taint":"OE","build_id":null,"path":null,"sha256":null,"hash_error":"no file","build_id_matches":null}`,
	`{"version":1,"type":"ready","programs":32,"socket":"/run/lac/lacd.sock"}`,
	`{"version":1,"type":"session","session":3,"tgid":1200,"uid":1000,"role":"game"}`,
	`{"version":1,"type":"event","seq":42,"ts_boot_ns":5000,"kind":"access_check","access":"attach","mode":2,"session":3,"target_tgid":1200,"actor_session":0,"actor_tgid":1300,"actor_pid":1300,"actor_uid":0,"actor_start_ns":4000,"actor_comm":"poke"}`,
	`{"version":1,"type":"event","seq":43,"ts_boot_ns":5001,"kind":"exec_map","session":3,"tgid":1200,"pid":1201,"via":"mmap","anonymous":false,"writable":false,"suppressed":0}`,
	`{"version":1,"type":"event","seq":44,"ts_boot_ns":5002,"kind":"perf","session":0,"target_tgid":0,"pmu":"cpu","pmu_type":4,"config":18446744073709551615,"bp_type":0,"cpu":-1,"sample_type":4096,"exclude_user":false,"aux":false,"actor_session":0,"actor_tgid":1,"actor_pid":1,"actor_uid":0,"actor_start_ns":0,"actor_comm":"perf"}`,
	`{"version":1,"type":"event","seq":45,"ts_boot_ns":5003,"kind":"bpf_access","object":"map","id":12,"name":"lac_config","access":"open","writable":true,"actor_tgid":1,"actor_pid":1,"actor_uid":0,"actor_start_ns":0,"actor_comm":"bpftool"}`,
	`{"version":1,"type":"event","seq":46,"ts_boot_ns":5004,"kind":"unknown","kind_number":99}`,
	`{"version":1,"type":"actor","tgid":1300,"start_ns":4000,"comm":"poke","exe_dev":2049,"exe_ino":77,"exe":"/usr/bin/poke","sha256":null,"hash_error":"gone","ancestors":[{"tgid":1,"exe":"/usr/lib/systemd/systemd","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}`,
	`{"version":1,"type":"mapping","session":3,"tgid":1200,"path":null,"dev":0,"ino":0,"deleted":false,"memory_backed":false,"writable":false,"unmapped":true,"sha256":null,"hash_error":"unreadable"}`,
	`{"version":1,"type":"anon_exec","session":3,"tgid":1200,"regions":1,"bytes":4096,"writable_regions":0}`,
	`{"version":1,"type":"module","name":"dummy","path":null,"sha256":null,"hash_error":"memory-backed"}`,
	`{"version":1,"type":"kernel_state","tainted":4096,"lockdown":"none","iommu":null}`,
	`{"version":1,"type":"heartbeat","count":6,"uptime_ns":5072843346,"interval_s":10,"last_seq":42,"dropped":null,"hooks_checked":5,"hooks_silent":[],"links_checked":32,"links_lost":[],"links_left_out":["lac_bpf_end_32"],"processes_checked":true,"modules_checked":true,"mismatches":0}`,
	`{"version":1,"type":"mismatch","check":"process","problem":"not_in_proc","tgid":9,"start_ns":1,"reachable":false}`,
	`{"version":1,"type":"mismatch","check":"module","problem":"not_in_sysfs","name":"ipvlan"}`,
}

@(test)
records_lacd_prints_meet_the_schema :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	for record in GOOD_RECORDS {
		expect_valid(t, &s, record)
	}
}

@(private = "file")
HEARTBEAT :: `{"version":1,"type":"heartbeat","count":6,"uptime_ns":5072843346,"interval_s":10,"last_seq":42,"dropped":0,"hooks_checked":5,"hooks_silent":[],"links_checked":32,"links_lost":[],"links_left_out":[],"processes_checked":true,"modules_checked":true,"mismatches":0}`

@(private = "file")
replace :: proc(text, old, new: string) -> string {
	result, _ := strings.replace(text, old, new, 1, context.temp_allocator)
	assert(result != text)
	return result
}

@(test)
an_unknown_record_type_fails :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	expect_valid(t, &s, HEARTBEAT)
	expect_invalid(t, &s, replace(HEARTBEAT, `"type":"heartbeat"`, `"type":"pulse"`), `/type: "pulse" is none of those known`)
}

@(test)
an_unknown_event_kind_fails :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	event := `{"version":1,"type":"event","seq":46,"ts_boot_ns":5004,"kind":"module_free","name":"dummy","actor_tgid":1,"actor_pid":1,"actor_uid":0,"actor_start_ns":0,"actor_comm":"rmmod"}`
	expect_valid(t, &s, event)
	expect_invalid(t, &s, replace(event, `"kind":"module_free"`, `"kind":"module_freed"`), `/kind: "module_freed" is none of those known`)
}

@(test)
a_missing_required_field_fails :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	expect_invalid(t, &s, replace(HEARTBEAT, `"dropped":0,`, ``), `"dropped" is missing`)
	// In an event, where the record is chosen by its kind.
	event := GOOD_RECORDS[11]
	expect_invalid(t, &s, replace(event, `"via":"mmap",`, ``), `"via" is missing`)
	// And the version, which every record has.
	expect_invalid(t, &s, replace(HEARTBEAT, `"version":1,`, ``), `"version" is missing`)
}

@(test)
a_field_of_the_wrong_type_fails :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	expect_invalid(t, &s, replace(HEARTBEAT, `"count":6`, `"count":"6"`), `/count: "6" is not of type "integer"`)
	expect_invalid(t, &s, replace(HEARTBEAT, `"processes_checked":true`, `"processes_checked":1`), `/processes_checked`)
	event := GOOD_RECORDS[10]
	expect_invalid(t, &s, replace(event, `"target_tgid":1200`, `"target_tgid":-1`), `/target_tgid: -1 is below 0`)
}

@(test)
another_version_fails :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	expect_invalid(t, &s, replace(HEARTBEAT, `"version":1`, `"version":2`), `/version`)
}

// The schemas leave fields open for receivers; strict mode, which the tests
// use, refuses one the schema does not describe, at any depth.
@(test)
an_undescribed_field_fails_only_in_strict_mode :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	added := replace(HEARTBEAT, `"mismatches":0`, `"mismatches":0,"pulse":1`)
	testing.expect_value(t, validate_text(&s, added), "")
	expect_invalid(t, &s, added, `/pulse: not described by the schema`)

	nested := replace(GOOD_RECORDS[0], `"class":"0x00ff00"`, `"class":"0x00ff00","driver":null`)
	testing.expect_value(t, validate_text(&s, nested), "")
	expect_invalid(t, &s, nested, `/iommu/passthrough/0/driver: not described`)

	// Fields described only by the alternative that matched count, those
	// of other alternatives do not.
	expect_invalid(t, &s, replace(GOOD_RECORDS[5], `"listed":false`, `"listed":false,"count":0`), `/count: not described`)
}

@(private = "file")
AK :: "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab"

@(test)
verdicts_meet_their_schemas :: proc(t: ^testing.T) {
	report := load_named(t, "verdict-report")
	expect_valid(
		t, &report,
		`{"valid":true,"session":3,"first":75,"last":80,"latest":80,"lost":0,"continuous":true,"checkpoint":false,"key":"e104000000000000000000000000000000000000000000000000000000000000","chain":"bdd6000000000000000000000000000000000000000000000000000000000000","uptime_ns":845021337912,"heartbeat":{"count":null,"interval_s":null,"gap":0,"longest_ms":null,"seconds_since":null,"dropped":null},"unmet":["iommu"]}`,
	)
	expect_valid(t, &report, `{"valid":false,"problem":"nonce expired"}`)
	expect_invalid(t, &report, `{"valid":false,"problem":"nonce stale"}`, `/problem`)
	// A record lac-verify cannot read, named by its number and type.
	expect_valid(t, &report, `{"valid":false,"problem":"record 12 (heartbeat) has version 2, which this lac-verify does not know"}`)
	expect_valid(t, &report, `{"valid":false,"problem":"record 12 (heartbeat) has a version this lac-verify does not know"}`)
	expect_valid(t, &report, `{"valid":false,"problem":"record 3 has no version"}`)
	expect_valid(t, &report, `{"valid":false,"problem":"record 3 (event) has a version that is not an integer"}`)
	expect_valid(t, &report, `{"valid":false,"problem":"record 3 is not a JSON object"}`)
	expect_invalid(t, &report, `{"valid":false,"problem":"record 3 (event) is new"}`, `/problem`)

	attest := load_named(t, "verdict-attest")
	expect_valid(
		t, &attest,
		`{"valid":true,"session":3,"last":80,"chain":"bdd6000000000000000000000000000000000000000000000000000000000000","ak":"04` + AK + `","reset_count":1,"restart_count":0,"firmware_version":"0000000000000001","pcrs":{"0":"e21b000000000000000000000000000000000000000000000000000000000000"},"ek":{"verified":false,"problem":"no certificate","template":"L-1","certificates_given":[],"public":"0001","id":"spki:5c1e000000000000000000000000000000000000000000000000000000000000"},"boot":{"problem":"pieces missing or out of order"},"activated":false,"checkpoint":"agreed","unmet":["replayed"]}`,
	)
	expect_invalid(t, &attest, `{"valid":true}`, `"session" is missing`)

	activation := load_named(t, "verdict-activation")
	expect_valid(t, &activation, `{"valid":true}`)
	expect_valid(t, &activation, `{"valid":false,"problem":"answer is not for this ak and endorsement key"}`)

	challenge := load_named(t, "verdict-challenge")
	expect_valid(t, &challenge, `{"challenge":"01c0","answer":"5e0b"}`)
	expect_valid(t, &challenge, `{"challenge":"01c0"}`)

	nonce := load_named(t, "verdict-nonce")
	expect_valid(t, &nonce, `{"nonce":"5e0b0000000000000000000000000000","after":80}`)

	ek_url := load_named(t, "verdict-ek-url")
	expect_valid(t, &ek_url, `{"amd":"https://ftpm.amd.com/pki/aia/a9f1","intel":"https://ekop.intel.com/ekcertservice/aowZ%3D"}`)
	expect_valid(t, &ek_url, `{"issuers":[]}`)
}

@(test)
the_validator_refuses_what_it_does_not_check :: proc(t: ^testing.T) {
	_, problem := load(`{"type":"object","dependentRequired":{}}`, context.temp_allocator)
	testing.expect(t, strings.contains(problem, `"dependentRequired"`), problem)
	_, problem = load(`{"$ref":"other.json#/$defs/x"}`, context.temp_allocator)
	testing.expect(t, strings.contains(problem, "does not lead"), problem)
	_, problem = load(`{"properties":{"a":{"type":"text"}}}`, context.temp_allocator)
	testing.expect(t, strings.contains(problem, "not a type"), problem)
}

@(test)
one_of_needs_exactly_one :: proc(t: ^testing.T) {
	s, problem := load(`{"oneOf":[{"type":"integer"},{"type":"number"}]}`, context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect(t, strings.contains(validate_text(&s, "1"), "matches 2 alternatives"))
	testing.expect_value(t, validate_text(&s, "1.5"), "")
	testing.expect(t, validate_text(&s, `"1"`) != "")
}

// A $ref must lead to a schema: not to some other value, nor to a map of
// properties, whose names would never be checked as keywords.
@(test)
a_ref_must_lead_to_a_schema :: proc(t: ^testing.T) {
	refused := [?]string {
		`{"description":"d","$ref":"#/description"}`,
		`{"$defs":{"a":{"enum":[1,2]}},"$ref":"#/$defs/a/enum"}`,
		`{"properties":{"a":{"type":"integer"}},"$ref":"#/properties"}`,
		`{"$defs":{"a":{"properties":{"b":true}}},"$ref":"#/$defs/a/properties"}`,
	}
	for text in refused {
		_, problem := load(text, context.temp_allocator)
		testing.expectf(t, strings.contains(problem, "does not lead to a schema"), "%s: %q", text, problem)
	}
	// A member of $defs is checked as a schema, $ref or not.
	_, not_schema := load(`{"$defs":{"a":1},"$ref":"#/$defs/a"}`, context.temp_allocator)
	testing.expect(t, strings.contains(not_schema, "a schema is an object or a boolean"), not_schema)
	// A map of properties is not a schema, so it is not checked as one;
	// what it holds is.
	_, problem := load(`{"$defs":{"a":{"properties":{"zzz":{"zzz":1}}}}}`, context.temp_allocator)
	testing.expect(t, strings.contains(problem, `keyword "zzz"`), problem)

	accepted := [?]string {
		`{"$ref":"#/$defs/a","$defs":{"a":{"type":"integer"}}}`,
		`{"properties":{"a":{"type":"integer"}},"items":{"$ref":"#/properties/a"}}`,
		`{"oneOf":[{"type":"integer"}],"items":{"$ref":"#/oneOf/0"}}`,
		`{"$defs":{"a/b":{"type":"integer"}},"items":{"$ref":"#/$defs/a~1b"}}`,
		`{"$defs":{"t":true},"items":{"$ref":"#/$defs/t"}}`,
	}
	for text in accepted {
		s, loaded := load(text, context.temp_allocator)
		testing.expectf(t, loaded == "", "%s: %q", text, loaded)
		if loaded == "" && strings.contains(text, "integer") {
			testing.expect(t, validate_text(&s, `["x"]`) != "", text)
		}
	}
}

// A $ref that comes back to where it started without going further into
// the instance would be followed for ever; it is refused when loaded.
@(test)
a_ref_that_loops_in_place_is_refused :: proc(t: ^testing.T) {
	looping := [?]string {
		`{"$ref":"#"}`,
		`{"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"allOf":[{"$ref":"#/$defs/a"}]}},"$ref":"#/$defs/a"}`,
		`{"anyOf":[{"type":"null"},{"$ref":"#"}]}`,
	}
	for text in looping {
		_, problem := load(text, context.temp_allocator)
		testing.expectf(t, strings.contains(problem, "leads back here"), "%s: %q", text, problem)
	}
	// Going further into the instance first is fine: a list of lists.
	s, problem := load(`{"type":"array","items":{"oneOf":[{"type":"integer"},{"$ref":"#"}]}}`, context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, validate_text(&s, `[1,[2,[3]]]`), "")
	testing.expect(t, validate_text(&s, `[1,[2,["3"]]]`) != "")
}

// Integers of 2^63 and more do not wrap round; numbers in a schema that
// could not be compared exactly are refused.
@(test)
large_integers_are_compared_as_they_are :: proc(t: ^testing.T) {
	unsigned, problem := load(`{"type":"integer","minimum":0}`, context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, validate_text(&unsigned, "18446744073709551615"), "")
	testing.expect_value(t, validate_text(&unsigned, "9223372036854775808"), "")
	testing.expect_value(t, validate_text(&unsigned, "100000000000000000000000"), "")
	testing.expect(t, strings.contains(validate_text(&unsigned, "-9223372036854775809"), "is below 0"))
	testing.expect(t, strings.contains(validate_text(&unsigned, "-1"), "-1 is below 0"))
	testing.expect(t, strings.contains(validate_text(&unsigned, "1.5"), "is not of type"))

	small: Schema
	small, problem = load(`{"maximum":31}`, context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect(t, strings.contains(validate_text(&small, "18446744073709551616"), "is above 31"))
	testing.expect(t, strings.contains(validate_text(&small, "18446744073709551615"), "is above 31"))
	testing.expect_value(t, validate_text(&small, "31"), "")

	// In a record: a config of 2^64 - 1 meets the schema, an inode of -1
	// does not.
	record := load_named(t, "record")
	expect_valid(t, &record, GOOD_RECORDS[12])
	expect_invalid(t, &record, replace(GOOD_RECORDS[16], `"ino":0`, `"ino":-1`), `/ino: -1 is below 0`)
	expect_invalid(t, &record, replace(GOOD_RECORDS[10], `"seq":42`, `"seq":-42`), `/seq: -42 is below 0`)

	for text in ([]string{`{"maximum":18446744073709551615}`, `{"minimum":-9007199254740992}`, `{"enum":[1,9007199254740993]}`, `{"const":{"a":[1e300]}}`}) {
		_, problem = load(text, context.temp_allocator)
		testing.expectf(t, strings.contains(problem, "too large a number"), "%s: %q", text, problem)
	}
}

// Strict mode looks inside arrays whose schema says nothing of their items,
// and inside values whose schema is true: an object there may have no
// properties.
@(test)
strict_mode_looks_inside_what_the_schema_leaves_open :: proc(t: ^testing.T) {
	s, problem := load(`{"properties":{"a":{"type":"array"},"b":true,"c":{"oneOf":[{"type":"array","items":{"properties":{"d":true}}},{"type":"null"}]}}}`, context.temp_allocator)
	testing.expect_value(t, problem, "")
	for text in ([]string{`{"a":[{"zzz":1}]}`, `{"a":[[{"zzz":1}]]}`, `{"b":{"zzz":1}}`, `{"b":[{"zzz":1}]}`, `{"c":[{"d":{"zzz":1}}]}`}) {
		testing.expectf(t, validate_text(&s, text) == "", "%s is valid when not strict", text)
		expect_invalid(t, &s, text, "zzz: not described by the schema")
	}
	// Items an "items" in an alternative describes count as described.
	expect_valid(t, &s, `{"a":[1,"x",null,[]],"b":{},"c":[{"d":3}]}`)
}

// The lists of values a field of a record takes are open, so that a record
// with a value a later lacd added meets the schema; strict mode, which the
// tests use, holds them to the values listed.
@(test)
value_lists_are_closed_only_in_strict_mode :: proc(t: ^testing.T) {
	s := load_named(t, "record")
	event := GOOD_RECORDS[10]
	newer := replace(event, `"access":"attach"`, `"access":"ptrace"`)
	testing.expect_value(t, validate_text(&s, newer), "")
	expect_invalid(t, &s, newer, `/access: "ptrace" is not one of ["attach","read"]`)
	// Still of the type the list is of.
	testing.expect(t, strings.contains(validate_text(&s, replace(event, `"access":"attach"`, `"access":1`)), "/access"))

	platform := replace(GOOD_RECORDS[0], `"lockdown":"integrity"`, `"lockdown":"total"`)
	testing.expect_value(t, validate_text(&s, platform), "")
	expect_invalid(t, &s, platform, `/lockdown: "total" is not one of`)
	expect_valid(t, &s, GOOD_RECORDS[1])

	// A type or kind the schema does not list still fails without strict.
	testing.expect(t, validate_text(&s, replace(HEARTBEAT, `"type":"heartbeat"`, `"type":"pulse"`)) != "")
	testing.expect(t, validate_text(&s, replace(event, `"kind":"access_check"`, `"kind":"access_checked"`)) != "")

	_, problem := load(`{"x-strict-enum":"a"}`, context.temp_allocator)
	testing.expect(t, strings.contains(problem, "not an array"), problem)
}

// What lac-verify ek-url prints: addresses for an EK, issuers for a
// certificate, or that the EK is malformed, and nothing else.
@(test)
ek_url_verdicts_are_one_of_three :: proc(t: ^testing.T) {
	s := load_named(t, "verdict-ek-url")
	for text in ([]string{
		`{"amd":"https://ftpm.amd.com/pki/aia/a9f1"}`,
		`{"amd":"https://ftpm.amd.com/pki/aia/a9f1","intel":"https://ekop.intel.com/ekcertservice/aowZ%3D"}`,
		`{"issuers":["http://example.com/ca.crt"]}`,
		`{"valid":false,"problem":"malformed endorsement key"}`,
	}) {
		expect_valid(t, &s, text)
		testing.expect_value(t, validate_text(&s, text), "")
	}
	for text in ([]string{
		`{"valid":false,"problem":"zzz","whatever":[1]}`,
		`{}`,
		`{"intel":"https://ekop.intel.com/ekcertservice/aowZ%3D"}`,
		`{"amd":1}`,
		`{"valid":true}`,
	}) {
		testing.expectf(t, validate_text(&s, text) != "", "%s meets the schema, without strict", text)
	}
}
