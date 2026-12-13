// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// What a receiver remembers about one game's lacd between replies, for
// receivers that let lac-verify keep it ("--state <file>"). One state
// follows one game on one machine: the run of lacd it talks to (its key),
// the game's log in it (session, last record and chain value), the
// checkpoint of an attestation that the reports have not reached yet, what
// the records said about the IOMMU and the heartbeats, the TPM it attested
// with, and the nonces and challenges handed out and not yet answered.
//
// Everything here works on a State in memory; reading and writing the file,
// and keeping two calls from doing so at once, is lac-verify's part.

import "core:encoding/json"
import "core:fmt"
import "core:strings"

STATE_VERSION :: 2

// Nonces and challenges handed out and not answered yet. Beyond these
// limits the oldest is forgotten; past its lifetime one is refused.
MAX_NONCES :: 64
MAX_CHALLENGES :: 8
NONCE_LIFETIME :: 600 // seconds
CHALLENGE_LIFETIME :: 600

// A heartbeat counts as late after this many of lacd's intervals.
HEARTBEAT_TOLERANCE :: 2

State :: struct {
	version:        int,
	// The run of lacd: its report key, "" before the first report; the
	// game's session in it; and where its log has been read up to.
	key:            string,
	session:        u64,
	last:           u64,
	chain:          string,
	// A checkpoint of this log from an attestation, beyond `last`: the
	// record number and chain value the TPM vouched for, which the next
	// reports must agree with once they reach it. "" if there is none.
	checkpoint_last:  u64,
	checkpoint_chain: string,
	// What the last record that spoke of the IOMMU said: "met", "unmet",
	// or "" if none has yet.
	iommu:          string,
	heartbeat:      State_Heartbeat,
	// From the last valid attestation, "" or 0 before one.
	ak:             string,
	reset_count:    u32,
	restart_count:  u32,
	// "x509:<SHA-256>" of the EK certificate checked, whether it verified,
	// the EK's public area, for challenges, and its name (ek_id). A state
	// written before the name was kept has none until the next attestation.
	ek_certificate: string,
	ek_verified:    bool,
	ek_public:      string,
	ek_id:          string,
	// The TPM key a challenge was answered for, and the EK's public area
	// it was made for: "" if none was. A state written before the EK was
	// kept has a key and no EK, which counts as no activation.
	activated:      string,
	activated_ek:   string,
	nonces:         [dynamic]State_Nonce,
	challenges:     [dynamic]State_Challenge,
}

State_Heartbeat :: struct {
	// The last heartbeat seen in this run of lacd, 0 if none.
	count:      u64,
	uptime_ns:  i64,
	// How often lacd says it sends one, 0 if it did not say.
	interval_s: i64,
	// The most drops a heartbeat in this run of lacd has counted.
	dropped:    i64,
}

State_Nonce :: struct {
	nonce:  string,
	issued: i64,
	used:   bool,
}

State_Challenge :: struct {
	answer: string,
	ak:     string,
	// The EK's public area the challenge was made for, in hex.
	ek:     string,
	issued: i64,
}

// Reads a state file's contents; an empty file is a new state.
state_parse :: proc(text: string, allocator := context.allocator) -> (state: State, ok: bool) {
	if strings.trim_space(text) == "" {
		return {version = STATE_VERSION}, true
	}
	if json.unmarshal_string(text, &state, allocator = allocator) != nil || state.version != STATE_VERSION {
		return {}, false
	}
	return state, true
}

state_format :: proc(state: State, allocator := context.allocator) -> string {
	data, err := json.marshal(state, {spec = .JSON}, allocator)
	assert(err == nil)
	return fmt.aprintf("%s\n", string(data), allocator = allocator)
}

// Records a nonce handed out at `now`.
state_issue_nonce :: proc(state: ^State, nonce: string, now: i64) {
	forget_expired(state, now)
	if len(state.nonces) >= MAX_NONCES {
		ordered_remove(&state.nonces, 0)
	}
	append(&state.nonces, State_Nonce{nonce = nonce, issued = now})
}

// Takes a nonce from the ones handed out, if it may be taken: "" if it was
// handed out, is not too old and was not used yet, otherwise why not.
@(private)
use_nonce :: proc(state: ^State, nonce: string, now: i64) -> (problem: string) {
	for &issued in state.nonces {
		if issued.nonce != nonce {
			continue
		}
		switch {
		case issued.used:
			return "nonce already used"
		case now - issued.issued > NONCE_LIFETIME:
			return "nonce expired"
		}
		issued.used = true
		return ""
	}
	return "nonce not issued"
}

@(private)
forget_expired :: proc(state: ^State, now: i64) {
	for i := len(state.nonces) - 1; i >= 0; i -= 1 {
		if now - state.nonces[i].issued > NONCE_LIFETIME {
			ordered_remove(&state.nonces, i)
		}
	}
	for i := len(state.challenges) - 1; i >= 0; i -= 1 {
		if now - state.challenges[i].issued > CHALLENGE_LIFETIME {
			ordered_remove(&state.challenges, i)
		}
	}
}

// What the heartbeats seen so far say, as of a reply.
Heartbeat_Facts :: struct {
	// The last heartbeat seen in this run of lacd, 0 if none.
	count:         u64,
	interval_s:    i64,
	// Heartbeat numbers skipped since the one seen before this reply.
	gap:           u64,
	// The longest time between two heartbeats seen one after the other,
	// on lacd's clock and per heartbeat between them; -1 if fewer than two.
	longest_ms:    i64,
	// The time from the last heartbeat to when lacd built this reply, on
	// lacd's clock, in milliseconds and in whole seconds; -1 if no
	// heartbeat was seen, or if the reply stops short of lacd's newest
	// record, which may be a later heartbeat.
	since_ms:      i64,
	seconds_since: i64,
	// The most drops the heartbeats of this run of lacd have counted, each
	// since lacd started; -1 if no heartbeat was seen.
	dropped:       i64,
	// Whether a heartbeat in this reply counts more drops than the ones
	// seen before it, or could not read the count.
	new_drops:     bool,
}

State_Report :: struct {
	using report:     Report,
	// The key and session of the log followed before, if this reply is
	// from another: a new key is lacd restarted, a new session the game
	// registered again.
	previous_key:     string,
	previous_session: u64,
	heartbeat:        Heartbeat_Facts,
	unmet:            Requirements,
}

// The parts of a report's statement read before it is checked, to know what
// to check it against. Nothing here is believed until verify_report has
// checked the signature over it.
@(private)
peek_statement :: proc(text: string) -> (statement: Statement, ok: bool) {
	lines := strings.split(strings.trim_right(text, "\n"), "\n", context.temp_allocator)
	if len(lines) < 2 {
		return {}, false
	}
	return statement, json.unmarshal_string(lines[len(lines) - 2], &statement, allocator = context.temp_allocator) == nil
}

// Checks a report against the state and, if it is valid, carries the state
// on past it. `nonce` is the one the receiver says it sent, or "" to take
// the one in the report, which must then be one the state handed out.
// `now` is the receiver's clock, in seconds since 1970, which the nonces are
// timed on; the heartbeats are timed on lacd's.
//
// A reply from another run of lacd, or another session of the game, is
// followed from the start of its log: it is valid only as an answer to a
// request for the records after 0.
check_report :: proc(
	state: ^State,
	text: string,
	nonce: string,
	required: Requirements,
	now: i64,
	allocator := context.allocator,
) -> (result: State_Report) {
	statement, _ := peek_statement(text)
	expected := Expectation {
		nonce            = nonce if nonce != "" else statement.nonce,
		after            = state.last,
		key              = state.key,
		chain            = state.chain,
		checkpoint_last  = state.checkpoint_last,
		checkpoint_chain = state.checkpoint_chain,
	}
	new_log := state.key != "" && (statement.key != state.key || statement.session != state.session)
	if new_log {
		expected.after = 0
		expected.key = ""
		expected.chain = ""
		expected.checkpoint_last = 0
		expected.checkpoint_chain = ""
		result.previous_key = state.key
		result.previous_session = state.session
	}
	result.report = verify_report(text, expected, allocator)
	if !result.valid && new_log && result.problem == "not an answer to this request" {
		// Signed by a new key, or for a new session, and not from the
		// start; check what can be checked, to say so.
		expected.after = statement.after
		if verify_report(text, expected, context.temp_allocator).valid {
			result.key = statement.key
			result.session = statement.session
			result.problem = "lacd restarted, ask from 0" if statement.key != state.key else "new session, ask from 0"
		}
		return
	}
	if !result.valid {
		return
	}
	if problem := use_nonce(state, expected.nonce, now); problem != "" {
		return {report = {problem = problem}}
	}
	forget_expired(state, now)

	if new_log {
		// A new session of the same lacd counts drops from the same start,
		// so those already seen are not new; a new key is a new run.
		dropped := state.heartbeat.dropped if result.key == state.key else 0
		state.key = ""
		state.iommu = ""
		state.heartbeat = {dropped = dropped}
	}
	before_iommu := state.iommu
	state.key = result.key
	state.session = result.session
	state.last = result.last
	state.chain = result.chain
	if new_log || result.checkpoint {
		state.checkpoint_last = 0
		state.checkpoint_chain = ""
	}

	stated, any_unmet, last_met := read_iommu(result.report)
	if stated {
		state.iommu = "met" if last_met else "unmet"
	}
	from_start := result.first - result.lost == 1
	if any_unmet || !stated && (from_start || before_iommu != "met") {
		result.unmet += {.Iommu}
	}

	result.heartbeat = follow_heartbeats(state, result.report)
	facts := result.heartbeat
	limit_ms := HEARTBEAT_TOLERANCE * facts.interval_s * 1000
	if facts.count == 0 || facts.interval_s <= 0 || facts.since_ms > limit_ms || facts.longest_ms > limit_ms {
		result.unmet += {.Heartbeat}
	}
	if facts.new_drops {
		result.unmet += {.No_Drops}
	}
	result.unmet &= required
	return
}

// Reads the heartbeat records of a valid reply into the state, and measures
// how long before the reply the last one came, on lacd's clock: the reply's
// `uptime_ns` against the heartbeat's. That does not depend on when the
// receiver fetches the reply, so a heartbeat that stopped shows in the
// first reply built more than two intervals after the last one.
@(private)
follow_heartbeats :: proc(state: ^State, report: Report) -> (facts: Heartbeat_Facts) {
	facts.longest_ms = -1
	previous := state.heartbeat
	for record in report.records {
		value, err := json.parse_string(record, .JSON, true, context.temp_allocator)
		object, is_object := value.(json.Object)
		if err != nil || !is_object {
			continue
		}
		if type, _ := object["type"].(json.String); type != "heartbeat" {
			continue
		}
		count, has_count := object["count"].(json.Integer)
		uptime, has_uptime := object["uptime_ns"].(json.Integer)
		interval, _ := object["interval_s"].(json.Integer)
		// lacd's count only goes up within a run, so one that does not is
		// not news of lacd: it must not move the state back or make the
		// heartbeat look fresh. A new run starts from a state whose count
		// check_report has set back to 0.
		if !has_count || !has_uptime || count <= 0 || u64(count) <= previous.count {
			continue
		}
		if previous.count > 0 && u64(count) > previous.count {
			between := u64(count) - previous.count
			facts.gap += between - 1
			facts.longest_ms = max(facts.longest_ms, (i64(uptime) - previous.uptime_ns) / i64(between) / 1_000_000)
		}
		// The count of drops only goes up within a run, and a heartbeat
		// counts those since lacd started, so a drop shows at the first
		// heartbeat after it even if the ones in between are lost.
		dropped := dropped_of(object)
		facts.new_drops ||= dropped < 0 || dropped > previous.dropped
		previous = {
			count      = u64(count),
			uptime_ns  = i64(uptime),
			interval_s = i64(interval),
			dropped    = max(previous.dropped, dropped),
		}
	}
	state.heartbeat = previous
	facts.count = previous.count
	facts.interval_s = previous.interval_s
	facts.dropped = previous.dropped if previous.count > 0 else -1
	facts.since_ms = -1
	facts.seconds_since = -1
	if previous.count > 0 && report.last == report.latest {
		facts.since_ms = max(report.uptime_ns - previous.uptime_ns, 0) / 1_000_000
		facts.seconds_since = facts.since_ms / 1000
	}
	return
}

// Writes what check_report adds to a valid report's verdict, each field
// starting with a comma.
write_state_facts :: proc(b: ^strings.Builder, result: State_Report) {
	if result.previous_key != "" && result.previous_key != result.key {
		fmt.sbprintf(b, `,"restarted":{{"previous_key":"%s","key":"%s"}}`, result.previous_key, result.key)
	} else if result.previous_key != "" {
		fmt.sbprintf(b, `,"new_session":{{"previous_session":%d,"session":%d}}`, result.previous_session, result.session)
	}
	facts := result.heartbeat
	strings.write_string(b, `,"heartbeat":{"count":`)
	if facts.count > 0 {
		fmt.sbprintf(b, `%d,"interval_s":%d,"gap":%d,"longest_ms":`, facts.count, facts.interval_s, facts.gap)
	} else {
		strings.write_string(b, `null,"interval_s":null,"gap":0,"longest_ms":`)
	}
	if facts.longest_ms >= 0 {
		fmt.sbprintf(b, "%d", facts.longest_ms)
	} else {
		strings.write_string(b, "null")
	}
	if facts.seconds_since >= 0 {
		fmt.sbprintf(b, `,"seconds_since":%d`, facts.seconds_since)
	} else {
		strings.write_string(b, `,"seconds_since":null`)
	}
	if facts.dropped >= 0 {
		fmt.sbprintf(b, `,"dropped":%d}}`, facts.dropped)
	} else {
		strings.write_string(b, `,"dropped":null}`)
	}
}

@(private)
peek_attestation_nonce :: proc(text: string) -> string {
	record: struct {
		nonce: string,
	}
	json.unmarshal_string(strings.trim_suffix(text, "\n"), &record, allocator = context.temp_allocator)
	return record.nonce
}

Previous_Attestation :: struct {
	reset_count:    u32,
	restart_count:  u32,
	ek_certificate: string,
	ek_id:          string,
	ek_verified:    bool,
}

State_Attestation :: struct {
	using attestation: Attestation,
	// The state's earlier attestation, if there was one with this TPM key.
	previous:          Maybe(Previous_Attestation),
	// Whether a challenge made for this TPM key and this EK was answered
	// before; set by state_record_ek, once the EK is known.
	activated:         bool,
	// What became of its checkpoint: "agreed" with the last report checked,
	// "pending" for the reports to come, or "unchecked" if it is of
	// another session, or of a record before the last one checked, whose
	// chain value the state no longer has.
	checkpoint:        string,
}

// Checks an attestation of the state's report key with the state's TPM key,
// if it has one, and of a nonce it handed out (or `nonce`, as for
// check_report).
check_attestation :: proc(
	state: ^State,
	text: string,
	nonce: string,
	now: i64,
	allocator := context.allocator,
) -> (result: State_Attestation) {
	if state.key == "" {
		result.problem = "no report checked yet"
		return
	}
	expected := Attestation_Expectation {
		nonce = nonce if nonce != "" else peek_attestation_nonce(text),
		key   = state.key,
		ak    = state.ak,
	}
	result.attestation = verify_attestation(text, expected, allocator)
	if !result.valid {
		return
	}
	switch {
	case result.session != state.session || result.last < state.last:
		result.checkpoint = "unchecked"
	case result.last == state.last:
		if result.chain != state.chain {
			return {attestation = {problem = "records do not match the attested checkpoint"}}
		}
		result.checkpoint = "agreed"
	case:
		result.checkpoint = "pending"
	}
	if problem := use_nonce(state, expected.nonce, now); problem != "" {
		return {attestation = {problem = problem}}
	}
	forget_expired(state, now)
	if result.checkpoint == "pending" {
		state.checkpoint_last = result.last
		state.checkpoint_chain = result.chain
	}
	if state.ak != "" {
		result.previous = Previous_Attestation{state.reset_count, state.restart_count, state.ek_certificate, state.ek_id, state.ek_verified}
	}
	state.ak = result.ak
	state.reset_count = result.reset_count
	state.restart_count = result.restart_count
	return
}

// Records what the EK check of a valid attestation found, and says in its
// verdict whether a challenge was answered for its TPM key and EK.
//
// Only an activation ties an EK to the TPM key that signed the quote: the
// machine sends the EK, and its certificate, unsigned, and could send
// another TPM's. So an activation counts for the TPM key and the EK it was
// made for, both; an attestation with the same TPM key and another EK is
// not activated, and needs a challenge of its own.
state_record_ek :: proc(state: ^State, result: ^State_Attestation, ek: Ek_Check) {
	result.activated =
		state.activated != "" && state.activated == result.ak &&
		state.activated_ek != "" && state.activated_ek == ek.public
	state.ek_certificate = ek.certificate
	state.ek_verified = ek.verified
	state.ek_public = ek.public
	state.ek_id = ek.id
}

write_attestation_facts :: proc(b: ^strings.Builder, result: State_Attestation) {
	fmt.sbprintf(b, `,"activated":%v`, result.activated)
	if previous, ok := result.previous.?; ok {
		// A state written before the EK's name was kept has none: null.
		id := fmt.tprintf(`"%s"`, previous.ek_id) if previous.ek_id != "" else "null"
		fmt.sbprintf(
			b,
			`,"previous":{{"reset_count":%d,"restart_count":%d,"certificate":"%s","id":%s,"verified":%v}}`,
			previous.reset_count, previous.restart_count, previous.ek_certificate, id, previous.ek_verified,
		)
	}
	fmt.sbprintf(b, `,"checkpoint":"%s"`, result.checkpoint)
}

// Records a challenge made for the state's TPM key and EK, and its answer.
state_issue_challenge :: proc(state: ^State, answer: string, now: i64) {
	forget_expired(state, now)
	if len(state.challenges) >= MAX_CHALLENGES {
		ordered_remove(&state.challenges, 0)
	}
	append(&state.challenges, State_Challenge{answer = answer, ak = state.ak, ek = state.ek_public, issued = now})
}

// Checks lacd's reply against the challenges outstanding, and if it answers
// one, records its TPM key and EK as activated. Returns that key.
check_state_activation :: proc(state: ^State, reply: string, now: i64) -> (ak: string, problem: string) {
	forget_expired(state, now)
	if len(state.challenges) == 0 {
		return "", "no challenge outstanding"
	}
	for challenge, i in state.challenges {
		answer := make([]u8, len(challenge.answer) / 2, context.temp_allocator)
		if !from_hex(challenge.answer, answer) {
			continue
		}
		valid: bool
		if valid, problem = check_activation(reply, answer); valid {
			ordered_remove(&state.challenges, i)
			state.activated = challenge.ak
			state.activated_ek = challenge.ek
			return challenge.ak, ""
		}
		if problem == "malformed" {
			return
		}
	}
	return
}
