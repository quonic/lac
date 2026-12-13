// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:container/queue"
import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:fmt"
import "core:strings"
import "core:testing"

NONCE :: "00112233aabbccdd"

// lacd's clock when it builds a report.
@(private = "file")
UPTIME_NS :: 7_000_000_000

@(private = "file")
Fixture :: struct {
	private_key: ed25519.Private_Key,
	key:         string,
	log:         Log,
}

@(private = "file")
make_fixture :: proc(f: ^Fixture, records: int, limit := 1 << 20) {
	assert(ed25519.private_key_generate(&f.private_key))
	key: [KEY_SIZE]u8
	ed25519.private_key_public_bytes(&f.private_key, key[:])
	f.key = strings.clone(to_hex(key[:]), context.temp_allocator)
	log_init(&f.log, key[:], 2, limit, context.temp_allocator)
	for i in 1 ..= records {
		log_append(&f.log, fmt.tprintf(`{{"version":1,"type":"test","number":%d}}`, i))
	}
}

@(private = "file")
fetch :: proc(f: ^Fixture, after: u64, max_bytes := 1 << 16) -> string {
	report, ok := build_report(&f.log, &f.private_key, after, NONCE, UPTIME_NS, max_bytes, context.temp_allocator)
	assert(ok)
	return report
}

@(test)
a_report_from_the_start_verifies :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 5)

	report := verify_report(fetch(&f, 0), {nonce = NONCE}, context.temp_allocator)
	testing.expect_value(t, report.problem, "")
	testing.expect(t, report.valid)
	testing.expect(t, report.continuous)
	testing.expect_value(t, report.session, 2)
	testing.expect_value(t, report.first, 1)
	testing.expect_value(t, report.last, 5)
	testing.expect_value(t, report.lost, 0)
	testing.expect_value(t, len(report.records), 5)
	testing.expect_value(t, report.key, f.key)
	testing.expect_value(t, report.uptime_ns, UPTIME_NS)
}

// A statement of the version before lacd's clock was in it, or without the
// clock, is refused.
@(test)
a_statement_without_lacds_clock_is_refused :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 2)
	text := fetch(&f, 0)
	testing.expect(t, strings.contains(text, fmt.tprintf(`"version":2,"session":2,"after":0,"first":1,"last":2,"latest":2,"uptime_ns":%d,`, UPTIME_NS)))
	older, _ := strings.replace(text, `"version":2,`, `"version":1,`, 1, context.temp_allocator)
	testing.expect_value(t, verify_report(older, {nonce = NONCE}, context.temp_allocator).problem, "unsupported version")

	unset, ok := build_report(&f.log, &f.private_key, 0, NONCE, 0, 1 << 16, context.temp_allocator)
	testing.expect(t, ok)
	testing.expect_value(t, verify_report(unset, {nonce = NONCE}, context.temp_allocator).problem, "malformed")
}

@(test)
a_later_report_continues_the_earlier_one :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 3)
	earlier := verify_report(fetch(&f, 0), {nonce = NONCE}, context.temp_allocator)
	log_append(&f.log, `{"version":1,"type":"test","number":4}`)

	later := verify_report(
		fetch(&f, earlier.last),
		{nonce = NONCE, after = earlier.last, key = earlier.key, chain = earlier.chain},
		context.temp_allocator,
	)
	testing.expect_value(t, later.problem, "")
	testing.expect(t, later.continuous)
	testing.expect_value(t, later.first, 4)
	testing.expect_value(t, later.last, 4)

	// The same reply does not pass for a continuation of something else.
	other := verify_report(
		fetch(&f, earlier.last),
		{nonce = NONCE, after = earlier.last, key = earlier.key, chain = later.chain},
		context.temp_allocator,
	)
	testing.expect_value(t, other.problem, "chain does not continue the last report")
}

@(test)
a_report_with_nothing_new_verifies :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 3)
	earlier := verify_report(fetch(&f, 0), {nonce = NONCE}, context.temp_allocator)

	again := verify_report(
		fetch(&f, 3),
		{nonce = NONCE, after = 3, key = earlier.key, chain = earlier.chain},
		context.temp_allocator,
	)
	testing.expect_value(t, again.problem, "")
	testing.expect_value(t, len(again.records), 0)
	testing.expect_value(t, again.chain, earlier.chain)
}

@(test)
asking_past_the_end_is_refused :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 3)
	_, ok := build_report(&f.log, &f.private_key, 4, NONCE, UPTIME_NS, 1 << 16, context.temp_allocator)
	testing.expect(t, !ok)
}

@(test)
a_changed_record_is_caught :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 5)
	changed, _ := strings.replace(fetch(&f, 0), `"number":3`, `"number":7`, 1, context.temp_allocator)

	report := verify_report(changed, {nonce = NONCE}, context.temp_allocator)
	testing.expect(t, !report.valid)
	testing.expect_value(t, report.problem, "records do not match the signed chain")
}

@(test)
a_removed_record_is_caught :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 5)
	shortened, _ := strings.replace(fetch(&f, 0), `{"version":1,"type":"test","number":3}` + "\n", "", 1, context.temp_allocator)

	report := verify_report(shortened, {nonce = NONCE}, context.temp_allocator)
	testing.expect_value(t, report.problem, "record numbers do not add up")
}

@(test)
reordered_records_are_caught :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 2)
	original := fetch(&f, 0)
	one := `{"version":1,"type":"test","number":1}` + "\n"
	two := `{"version":1,"type":"test","number":2}` + "\n"
	swapped := strings.concatenate({two, one, original[len(one) + len(two):]}, context.temp_allocator)

	report := verify_report(swapped, {nonce = NONCE}, context.temp_allocator)
	testing.expect_value(t, report.problem, "records do not match the signed chain")
}

// lac-verify knows records of version 1 only. A report that holds a record
// of any other version, or one without a version, is refused whole, though
// lacd's key signed it: lac-verify cannot tell what such a record means.
@(test)
a_record_of_a_version_lac_verify_does_not_know_is_refused :: proc(t: ^testing.T) {
	refused :: proc(record: string) -> Report {
		f: Fixture
		make_fixture(&f, 2)
		log_append(&f.log, record)
		log_append(&f.log, `{"version":1,"type":"test","number":4}`)
		return verify_report(fetch(&f, 0), {nonce = NONCE}, context.temp_allocator)
	}
	cases := [?]struct {
		record, problem: string,
	} {
		{`{"version":2,"type":"heartbeat","count":1}`, "record 3 (heartbeat) has version 2, which this lac-verify does not know"},
		{`{"type":"heartbeat","count":1}`, "record 3 (heartbeat) has no version"},
		{`{"type":"heartbeat","count":1,"version":0}`, "record 3 (heartbeat) has version 0, which this lac-verify does not know"},
		{`{"version":"1","type":"heartbeat"}`, "record 3 (heartbeat) has a version that is not an integer"},
		{`{"version":1.5,"type":"heartbeat"}`, "record 3 (heartbeat) has a version that is not an integer"},
		{`{"version":null,"type":"heartbeat"}`, "record 3 (heartbeat) has a version that is not an integer"},
		// 2^64 + 1, which a 64-bit reader would wrap round to 1.
		{`{"version":18446744073709551617,"type":"heartbeat"}`, "record 3 (heartbeat) has a version this lac-verify does not know"},
		// A type that is not a plain name is left out of the problem.
		{`{"version":2,"type":"a\"b"}`, "record 3 has version 2, which this lac-verify does not know"},
		{`{"version":2}`, "record 3 has version 2, which this lac-verify does not know"},
		{`not json`, "record 3 is not a JSON object"},
		{`[1]`, "record 3 is not a JSON object"},
	}
	for c in cases {
		report := refused(c.record)
		testing.expectf(t, report.problem == c.problem, "%s: got %q", c.record, report.problem)
		testing.expect(t, !report.valid)
		testing.expect_value(t, len(report.records), 0)
	}
	// Written another way, version 1 is still version 1.
	testing.expect_value(t, refused(`{"type":"heartbeat","version":1.0}`).problem, "")
}

@(test)
a_changed_statement_is_caught :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 5)
	changed, _ := strings.replace(fetch(&f, 0), `"latest":5`, `"latest":9`, 1, context.temp_allocator)

	report := verify_report(changed, {nonce = NONCE}, context.temp_allocator)
	testing.expect_value(t, report.problem, "bad signature")
}

@(test)
an_answer_to_another_question_is_caught :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 5)
	report := fetch(&f, 2)

	testing.expect_value(
		t,
		verify_report(report, {nonce = "ffff", after = 2}, context.temp_allocator).problem,
		"not an answer to this nonce",
	)
	testing.expect_value(
		t,
		verify_report(report, {nonce = NONCE, after = 0}, context.temp_allocator).problem,
		"not an answer to this request",
	)
}

@(test)
another_key_is_caught :: proc(t: ^testing.T) {
	f, impostor: Fixture
	make_fixture(&f, 5)
	make_fixture(&impostor, 5)

	report := verify_report(fetch(&impostor, 0), {nonce = NONCE, key = f.key}, context.temp_allocator)
	testing.expect_value(t, report.problem, "signed by a different key")
}

@(test)
dropped_records_are_counted_not_hidden :: proc(t: ^testing.T) {
	f: Fixture
	// Room for about three of the ten records.
	make_fixture(&f, 10, 80)

	report := verify_report(fetch(&f, 0), {nonce = NONCE}, context.temp_allocator)
	testing.expect_value(t, report.problem, "")
	testing.expect(t, report.lost > 0)
	testing.expect(t, !report.continuous)
	testing.expect_value(t, report.last, 10)
	testing.expect_value(t, report.first, 1 + report.lost)
	testing.expect_value(t, u64(len(report.records)), 10 - report.lost)
}

@(test)
a_long_log_comes_in_parts_that_join_up :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 20)

	expected := Expectation {
		nonce = NONCE,
	}
	parts, total := 0, 0
	for {
		report := verify_report(fetch(&f, expected.after, 100), expected, context.temp_allocator)
		testing.expect_value(t, report.problem, "")
		testing.expect(t, report.continuous)
		if !report.valid {
			return
		}
		parts += 1
		total += len(report.records)
		expected.after, expected.key, expected.chain = report.last, report.key, report.chain
		if report.last == report.latest {
			break
		}
	}
	testing.expect(t, parts > 1)
	testing.expect_value(t, total, 20)
}

@(test)
nonces_are_lower_case_hex :: proc(t: ^testing.T) {
	testing.expect(t, valid_nonce("0a1b"))
	testing.expect(t, !valid_nonce(""))
	testing.expect(t, !valid_nonce("0A1B"))
	testing.expect(t, !valid_nonce(`a","key":"`))
	testing.expect(t, !valid_nonce(strings.repeat("a", MAX_NONCE_LENGTH + 1, context.temp_allocator)))
}

// A quote as a TPM would produce it, signed with a key made for the test.
@(private)
Quoted :: struct {
	record: string,
	key:    string,
	ak:     string,
}

@(private)
put :: proc(b: ^[dynamic]u8, value: u64, size: uint) {
	for i := size; i > 0; i -= 1 {
		append(b, u8(value >> (8 * (i - 1))))
	}
}

@(private = "file")
LOGS :: [Measurement_Log]Log_State {
	.Firmware = {size = 1234},
	.Systemd  = {size = 56},
	.Ima      = {problem = "withheld"},
}

// Any bytes, which the record carries unchanged.
@(private = "file")
CMDLINE :: "root=/dev/sda1 quiet \"x\"\x01 caf\u00e9"

// `bitmap` is the registers the quote says it covers, as the TPM writes
// them; by default the first len(quoted_values).
@(private)
make_quote :: proc(nonce: string, quoted_values, sent_values: []Digest, bitmap: []u8 = nil) -> (q: Quoted) {
	ak_private: ecdsa.Private_Key
	assert(ecdsa.private_key_generate(&ak_private, .SECP256R1))
	ak: [AK_SIZE]u8
	ecdsa.private_key_public_bytes(&ak_private, ak[:])

	key: [KEY_SIZE]u8
	for &b, i in key {
		b = u8(i)
	}
	qualifying := qualifying_data(key[:], CHECKPOINT, nonce)
	digest := pcr_digest(quoted_values)

	quote := make([dynamic]u8, context.temp_allocator)
	put(&quote, TPM_GENERATED_VALUE, 4)
	put(&quote, TPM_ST_ATTEST_QUOTE, 2)
	put(&quote, 4, 2) // the signing key's name
	append(&quote, 1, 2, 3, 4)
	put(&quote, len(qualifying), 2)
	append(&quote, ..qualifying[:])
	put(&quote, 123456, 8) // clock
	put(&quote, 7, 4) // resets
	put(&quote, 1, 4) // restarts
	put(&quote, 1, 1)
	put(&quote, 0x2024, 8) // firmware
	put(&quote, 1, 4) // one selection
	put(&quote, TPM_ALG_SHA256, 2)
	if bitmap == nil {
		mask := u32(1) << uint(len(quoted_values)) - 1
		put(&quote, 3, 1)
		append(&quote, u8(mask), u8(mask >> 8), u8(mask >> 16))
	} else {
		put(&quote, u64(len(bitmap)), 1)
		append(&quote, ..bitmap)
	}
	put(&quote, len(digest), 2)
	append(&quote, ..digest[:])

	signature: [QUOTE_SIGNATURE_SIZE]u8
	assert(ecdsa.sign_raw(&ak_private, .SHA256, quote[:], signature[:]))

	b := strings.builder_make(context.temp_allocator)
	write_attestation(
		&b, nonce, key[:], CHECKPOINT, ak[:], quote[:], signature[:], sent_values, nil,
		transmute([]u8)string(CMDLINE), LOGS,
	)
	q.record = strings.to_string(b)
	q.key = strings.clone(to_hex(key[:]), context.temp_allocator)
	q.ak = strings.clone(to_hex(ak[:]), context.temp_allocator)
	return
}

@(private)
some_registers :: proc() -> []Digest {
	values := make([]Digest, 3, context.temp_allocator)
	for &value, i in values {
		value[0] = u8(i + 1)
	}
	return values
}

@(test)
an_attestation_verifies :: proc(t: ^testing.T) {
	values := some_registers()
	q := make_quote(NONCE, values, values)

	result := verify_attestation(q.record, {nonce = NONCE, key = q.key}, context.temp_allocator)
	testing.expect_value(t, result.problem, "")
	testing.expect(t, result.valid)
	testing.expect_value(t, result.ak, q.ak)
	testing.expect_value(t, result.pcr_mask, 0b111)
	testing.expect_value(t, result.reset_count, 7)
	testing.expect_value(t, len(result.pcrs), 3)
	testing.expect_value(t, result.cmdline, CMDLINE)
	testing.expect_value(t, result.logs, LOGS)

	enrolled := verify_attestation(q.record, {nonce = NONCE, key = q.key, ak = q.ak}, context.temp_allocator)
	testing.expect(t, enrolled.valid)
}

// A TPM has registers 0 to 23. A selection may be written in more bytes
// than that needs, but one that names register 24 or above is refused,
// though it is signed and its values match.
@(test)
a_quote_of_a_register_past_23_is_refused :: proc(t: ^testing.T) {
	values := some_registers()[:1]

	beyond := make_quote(NONCE, values, values, {0x00, 0x00, 0x00, 0x01})
	testing.expect_value(
		t,
		verify_attestation(beyond.record, {nonce = NONCE, key = beyond.key}, context.temp_allocator).problem,
		"not a quote of SHA-256 registers",
	)

	for bitmap in ([][]u8{{0x01, 0x00, 0x00}, {0x01, 0x00, 0x00, 0x00}}) {
		q := make_quote(NONCE, values, values, bitmap)
		result := verify_attestation(q.record, {nonce = NONCE, key = q.key}, context.temp_allocator)
		testing.expect_value(t, result.problem, "")
		testing.expect(t, result.valid)
		testing.expect_value(t, result.pcr_mask, 1)
	}
}

// A quote over no registers verifies: lac-verify checks that the values sent
// are the ones the quote covers, however few, and leaves which registers
// matter to the receiver (or to --require).
@(test)
a_quote_of_no_registers_verifies :: proc(t: ^testing.T) {
	for bitmap in ([][]u8{{0x00, 0x00, 0x00}, {0x00}}) {
		q := make_quote(NONCE, nil, nil, bitmap)
		result := verify_attestation(q.record, {nonce = NONCE, key = q.key}, context.temp_allocator)
		testing.expect_value(t, result.problem, "")
		testing.expect(t, result.valid)
		testing.expect_value(t, result.pcr_mask, 0)
		testing.expect_value(t, len(result.pcrs), 0)
		testing.expect_value(
			t,
			unmet_attestation_requirements(result.pcr_mask, 0, #partial {.Pcrs = DEFAULT_REQUIRED_REGISTERS}),
			Attestation_Requirements{.Pcrs},
		)
	}
}

// Version 6 had the certificates of the TPM's chain and those the machine
// keeps outside the TPM, 5 all but the latter, 4 not the logs' sizes
// either, 3 only the checkpoint, and 2 neither; lac-verify takes only the
// version lacd writes.
@(test)
an_attestation_of_an_earlier_version_is_refused :: proc(t: ^testing.T) {
	values := some_registers()
	q := make_quote(NONCE, values, values)
	testing.expect(t, strings.contains(q.record, `"version":7,`))
	testing.expect(t, strings.contains(q.record, `"session":2,"last":4,`))
	testing.expect(t, strings.contains(q.record, `"cmdline":"`))
	testing.expect(t, strings.contains(q.record, `"logs":{"firmware":{"size":1234}`))
	testing.expect(t, !strings.contains(q.record, `"ek_chain"`))
	for version in ([]string{`"version":6,`, `"version":5,`, `"version":4,`, `"version":3,`, `"version":2,`}) {
		older, _ := strings.replace(q.record, `"version":7,`, version, 1, context.temp_allocator)
		testing.expect_value(
			t,
			verify_attestation(older, {nonce = NONCE, key = q.key}, context.temp_allocator).problem,
			"unsupported version",
		)
	}
}

@(test)
an_attestation_for_another_nonce_or_key_is_caught :: proc(t: ^testing.T) {
	values := some_registers()
	q := make_quote(NONCE, values, values)

	testing.expect_value(
		t,
		verify_attestation(q.record, {nonce = "ffff", key = q.key}, context.temp_allocator).problem,
		"not an answer to this nonce and key",
	)
	other_key := strings.repeat("ab", KEY_SIZE, context.temp_allocator)
	testing.expect_value(
		t,
		verify_attestation(q.record, {nonce = NONCE, key = other_key}, context.temp_allocator).problem,
		"not an answer to this nonce and key",
	)

	// Claiming another key in the record does not help: the TPM signed the
	// hash of the one it was given.
	claimed, _ := strings.replace(q.record, q.key, other_key, 1, context.temp_allocator)
	testing.expect_value(
		t,
		verify_attestation(claimed, {nonce = NONCE, key = other_key}, context.temp_allocator).problem,
		"quote was not made for this nonce, key and checkpoint",
	)
}

@(private = "file")
CHECKPOINT :: Checkpoint {
	session = 2,
	last    = 4,
	chain   = {0 = 0xcc, 31 = 0xcc},
}

@(test)
an_attestation_carries_its_checkpoint :: proc(t: ^testing.T) {
	values := some_registers()
	q := make_quote(NONCE, values, values)
	result := verify_attestation(q.record, {nonce = NONCE, key = q.key}, context.temp_allocator)
	testing.expect(t, result.valid)
	testing.expect_value(t, result.session, 2)
	testing.expect_value(t, result.last, 4)
	chain := CHECKPOINT.chain
	testing.expect_value(t, result.chain, to_hex(chain[:]))

	// Another checkpoint claimed in the record: the TPM signed the one it
	// was given.
	for change in ([][2]string{{`"last":4,`, `"last":5,`}, {`"session":2,`, `"session":3,`}, {`"chain":"cc`, `"chain":"dd`}}) {
		claimed, _ := strings.replace(q.record, change[0], change[1], 1, context.temp_allocator)
		testing.expect_value(
			t,
			verify_attestation(claimed, {nonce = NONCE, key = q.key}, context.temp_allocator).problem,
			"quote was not made for this nonce, key and checkpoint",
		)
	}
}

// The chain value after record `number` of the fixture's log.
@(private = "file")
chain_after :: proc(f: ^Fixture, number: u64) -> string {
	oldest := f.log.next - u64(queue.len(f.log.entries))
	chain := queue.get(&f.log.entries, int(number - oldest)).chain
	return strings.clone(to_hex(chain[:]), context.temp_allocator)
}

@(test)
records_are_checked_against_an_attested_checkpoint :: proc(t: ^testing.T) {
	f: Fixture
	make_fixture(&f, 6)
	report := fetch(&f, 2)

	// Inside the records, at their start and at their end.
	for at in ([]u64{4, 2, 6}) {
		expected := Expectation {
			nonce            = NONCE,
			after            = 2,
			checkpoint_last  = at,
			checkpoint_chain = chain_after(&f, at),
		}
		verdict := verify_report(report, expected, context.temp_allocator)
		testing.expect_value(t, verdict.problem, "")
		testing.expect(t, verdict.checkpoint)
	}

	// Records that disagree with what the TPM vouched for, which is what a
	// copied key signs.
	disagrees := verify_report(
		report,
		{nonce = NONCE, after = 2, checkpoint_last = 4, checkpoint_chain = chain_after(&f, 5)},
		context.temp_allocator,
	)
	testing.expect_value(t, disagrees.problem, "records do not match the attested checkpoint")

	// A checkpoint the records do not reach yet is for a later report.
	later := verify_report(
		report,
		{nonce = NONCE, after = 2, checkpoint_last = 7, checkpoint_chain = chain_after(&f, 5)},
		context.temp_allocator,
	)
	testing.expect(t, later.valid)
	testing.expect(t, !later.checkpoint)
}

@(test)
register_values_that_were_not_quoted_are_caught :: proc(t: ^testing.T) {
	quoted := some_registers()
	sent := some_registers()
	sent[1][5] = 0xff
	q := make_quote(NONCE, quoted, sent)

	result := verify_attestation(q.record, {nonce = NONCE, key = q.key}, context.temp_allocator)
	testing.expect_value(t, result.problem, "register values do not match the quote")
}

@(test)
an_attestation_by_another_tpm_is_caught :: proc(t: ^testing.T) {
	values := some_registers()
	q := make_quote(NONCE, values, values)
	other := make_quote(NONCE, values, values)

	result := verify_attestation(q.record, {nonce = NONCE, key = q.key, ak = other.ak}, context.temp_allocator)
	testing.expect_value(t, result.problem, "signed by a different TPM key")
}

@(test)
a_changed_quote_is_caught :: proc(t: ^testing.T) {
	values := some_registers()
	q := make_quote(NONCE, values, values)
	// The quote starts with the fixed marker ff544347.
	changed, _ := strings.replace(q.record, `"quote":"ff544347`, `"quote":"ff544348`, 1, context.temp_allocator)

	result := verify_attestation(changed, {nonce = NONCE, key = q.key}, context.temp_allocator)
	testing.expect_value(t, result.problem, "bad signature")
}

// An EFI_SIGNATURE_LIST of SHA-256 entries, one per value, as efivarfs gives
// it: attributes first.
@(private = "file")
sha256_signature_list :: proc(values: ..u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x07, 0, 0, 0) // attributes
	sha256 := EFI_CERT_SHA256
	append(&b, ..sha256[:])
	size := 28 + 48 * len(values)
	append(&b, u8(size), u8(size >> 8), 0, 0) // list size
	append(&b, 0, 0, 0, 0) // header size
	append(&b, 48, 0, 0, 0) // signature size: owner and hash
	for value in values {
		for _ in 0 ..< 16 {
			append(&b, 0xee) // owner
		}
		for _ in 0 ..< 32 {
			append(&b, value)
		}
	}
	return b[:]
}

@(test)
the_parts_of_a_split_variable_join_up :: proc(t: ^testing.T) {
	parts := [][]u8{sha256_signature_list(1, 2), sha256_signature_list(3), sha256_signature_list(4)}
	value, ok := join_efi_variable_parts(parts, context.temp_allocator)
	testing.expect(t, ok)
	entries := signature_list_entries(value, context.temp_allocator)
	testing.expect_value(t, len(entries), 4)
	for entry, i in entries {
		hash: [32]u8
		for &b in hash {
			b = u8(i + 1)
		}
		testing.expect_value(t, entry, strings.concatenate({"sha256:", to_hex(hash[:])}, context.temp_allocator))
	}
}

@(test)
a_variable_without_its_first_part_is_missing :: proc(t: ^testing.T) {
	value, ok := join_efi_variable_parts(nil, context.temp_allocator)
	testing.expect(t, !ok)
	b := strings.builder_make(context.temp_allocator)
	write_json_strings(&b, signature_list_entries(value, context.temp_allocator), ok)
	testing.expect_value(t, strings.to_string(b), "null")
}
