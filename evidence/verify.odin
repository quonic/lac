// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:crypto/ed25519"
import "core:encoding/json"
import "core:fmt"
import "core:math"
import "core:strings"

// The version of the record format lacd prints, which every record carries
// as "version". It changes only when a record changes in a way a receiver
// written for the old one would misread; see docs/records.md. A report's
// statement has its own version (STATEMENT_VERSION).
RECORD_VERSION :: 1

// The record versions this lac-verify knows. A report that holds a record of
// any other version is refused: what such a record means is not known here.
RECORD_VERSIONS := [?]i64{RECORD_VERSION}

// What the receiver knows before it looks at a report.
Expectation :: struct {
	// The nonce it sent, and the record number it asked to continue after.
	nonce: string,
	after: u64,
	// The key earlier reports were signed with, in hex; "" if this is the
	// first one.
	key:   string,
	// The chain value the last report ended with, in hex; "" if unknown.
	chain: string,
	// A checkpoint from an attestation, which the records must agree with
	// if they reach it: the record number and the chain value after it, in
	// hex; "" if none.
	checkpoint_last:  u64,
	checkpoint_chain: string,
}

Report :: struct {
	valid:      bool,
	// Why not, if not.
	problem:    string,
	session:    u64,
	first:      u64,
	last:       u64,
	latest:     u64,
	// lacd's clock when it built the reply: nanoseconds since it started,
	// as in its heartbeats' `uptime_ns`.
	uptime_ns:  i64,
	// Records between `after` and `first` that lacd no longer had.
	lost:       u64,
	// Whether the chain was tied to where the last report left off, or to
	// the start of the log. False if there was nothing to tie it to: records
	// were lost, or the receiver gave no chain value.
	continuous: bool,
	// Whether the records reached the checkpoint given, and agreed with it.
	// False if they did not reach it: the receiver passes it again.
	checkpoint: bool,
	// Both in hex, for the next Expectation.
	key:        string,
	chain:      string,
	records:    []string,
}

@(private)
Statement :: struct {
	type:       string,
	version:    int,
	session:    u64,
	after:      u64,
	first:      u64,
	last:       u64,
	latest:     u64,
	uptime_ns:  i64,
	prev_chain: string,
	chain:      string,
	nonce:      string,
	key:        string,
}

@(private)
Signature :: struct {
	type: string,
	alg:  string,
	sig:  string,
}

// Checks a report as built by build_report. A report is valid if the
// statement is signed by the key it names, answers this receiver's question,
// and the records are exactly the ones the statement vouches for.
//
// Every record must be a JSON object whose "version" is one of
// RECORD_VERSIONS; if one is not, the whole report is refused, and the
// problem names that record by its number.
//
// That says the records are what the holder of the key recorded. Whether
// that key belongs to a lacd worth believing is a separate question; see
// verify_attestation.
verify_report :: proc(text: string, expected: Expectation, allocator := context.allocator) -> (report: Report) {
	if len(text) == 0 || text[len(text) - 1] != '\n' {
		report.problem = "truncated"
		return
	}
	lines := strings.split(text[:len(text) - 1], "\n", allocator)
	if len(lines) < 2 {
		report.problem = "truncated"
		return
	}
	statement_line := lines[len(lines) - 2]
	signature_line := lines[len(lines) - 1]
	records := lines[:len(lines) - 2]

	statement: Statement
	signature: Signature
	if json.unmarshal_string(signature_line, &signature, allocator = allocator) != nil ||
	   json.unmarshal_string(statement_line, &statement, allocator = allocator) != nil ||
	   signature.type != "signature" || statement.type != "statement" {
		report.problem = "malformed"
		return
	}
	if signature.alg != "ed25519" || statement.version != STATEMENT_VERSION {
		report.problem = "unsupported version"
		return
	}

	key: [KEY_SIZE]u8
	signature_bytes: [SIGNATURE_SIZE]u8
	previous, final: Digest
	public_key: ed25519.Public_Key
	if !from_hex(statement.key, key[:]) || !from_hex(signature.sig, signature_bytes[:]) ||
	   !from_hex(statement.prev_chain, previous[:]) || !from_hex(statement.chain, final[:]) ||
	   !ed25519.public_key_set_bytes(&public_key, key[:]) || statement.uptime_ns <= 0 {
		report.problem = "malformed"
		return
	}
	if !ed25519.verify(&public_key, transmute([]u8)statement_line, signature_bytes[:]) {
		report.problem = "bad signature"
		return
	}

	// From here on the statement is what the key's holder said.
	if expected.key != "" && statement.key != expected.key {
		report.problem = "signed by a different key"
		return
	}
	if statement.nonce != expected.nonce {
		report.problem = "not an answer to this nonce"
		return
	}
	if statement.after != expected.after {
		report.problem = "not an answer to this request"
		return
	}
	if statement.first <= statement.after || statement.last + 1 < statement.first ||
	   statement.last > statement.latest ||
	   u64(len(records)) != statement.last + 1 - statement.first {
		report.problem = "record numbers do not add up"
		return
	}

	switch {
	case statement.first == 1:
		if previous != genesis(key[:], statement.session) {
			report.problem = "chain does not start where this log starts"
			return
		}
		report.continuous = true
	case statement.first == statement.after + 1 && expected.chain != "":
		if statement.prev_chain != expected.chain {
			report.problem = "chain does not continue the last report"
			return
		}
		report.continuous = true
	}

	// Where the checkpoint is among these records, if it is: record
	// `first - 1` is the chain value before them.
	at_checkpoint := expected.checkpoint_chain != "" &&
		expected.checkpoint_last + 1 >= statement.first && expected.checkpoint_last <= statement.last
	agrees := true
	chain := previous
	for record, i in records {
		if at_checkpoint && expected.checkpoint_last == statement.first + u64(i) - 1 {
			agrees = to_hex(chain[:]) == expected.checkpoint_chain
		}
		chain = extend(chain, record)
	}
	if at_checkpoint && expected.checkpoint_last == statement.last {
		agrees = to_hex(chain[:]) == expected.checkpoint_chain
	}
	if chain != final {
		report.problem = "records do not match the signed chain"
		return
	}
	if !agrees {
		report.problem = "records do not match the attested checkpoint"
		return
	}
	for record, i in records {
		if problem := check_record_version(record, statement.first + u64(i), allocator); problem != "" {
			report.problem = problem
			return
		}
	}

	report.valid = true
	report.checkpoint = at_checkpoint
	report.session = statement.session
	report.first = statement.first
	report.last = statement.last
	report.latest = statement.latest
	report.uptime_ns = statement.uptime_ns
	report.lost = statement.first - (statement.after + 1)
	report.key = statement.key
	report.chain = statement.chain
	report.records = records
	return
}

// Why lac-verify cannot read the record numbered `number`, or "" if it can:
// it must be a JSON object whose "version" is one this lac-verify knows.
// The problem names the record by its number and, if it has one that is a
// plain name, its type.
@(private)
check_record_version :: proc(record: string, number: u64, allocator := context.allocator) -> string {
	value, err := json.parse_string(record, .JSON, true, context.temp_allocator)
	object, is_object := value.(json.Object)
	if err != nil || !is_object {
		return fmt.aprintf("record %d is not a JSON object", number, allocator = allocator)
	}
	name := fmt.tprintf("record %d", number)
	if type, has_type := object["type"].(json.String); has_type && plain_name(type) {
		name = fmt.tprintf("record %d (%s)", number, type)
	}
	version, has_version := object["version"]
	if !has_version {
		return fmt.aprintf("%s has no version", name, allocator = allocator)
	}

	// The JSON reader keeps integers in 64 bits and wraps those that do
	// not fit, so 2^64 + 1 would read as 1. As a float, read separately,
	// such a number keeps its size, if not every digit.
	as_float: f64
	if again, again_err := json.parse_string(record, .JSON, false, context.temp_allocator); again_err == nil {
		as_float, _ = again.(json.Object)["version"].(json.Float)
	}
	n: i64
	#partial switch v in version {
	case json.Integer:
		if f64(v) != as_float {
			return fmt.aprintf("%s has a version this lac-verify does not know", name, allocator = allocator)
		}
		n = v
	case json.Float:
		if math.trunc(v) != v || math.is_inf(v) {
			return fmt.aprintf("%s has a version that is not an integer", name, allocator = allocator)
		}
		if abs(v) >= 1 << 62 {
			return fmt.aprintf("%s has a version this lac-verify does not know", name, allocator = allocator)
		}
		n = i64(v)
	case:
		return fmt.aprintf("%s has a version that is not an integer", name, allocator = allocator)
	}
	for known in RECORD_VERSIONS {
		if n == known {
			return ""
		}
	}
	return fmt.aprintf("%s has version %d, which this lac-verify does not know", name, n, allocator = allocator)
}

// Whether `text` is a name like those of lacd's record types: lower-case
// letters and underscores, which can go in a problem string as they are.
@(private)
plain_name :: proc(text: string) -> bool {
	if len(text) == 0 || len(text) > 64 {
		return false
	}
	for ch in transmute([]u8)text {
		if !(ch >= 'a' && ch <= 'z') && ch != '_' {
			return false
		}
	}
	return true
}
