// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:crypto/ed25519"
import "core:fmt"
import "core:strings"
import "core:testing"

// A run of lacd as far as a receiver sees it: a key and one game's log.
@(private = "file")
Run :: struct {
	private_key: ed25519.Private_Key,
	key:         string,
	log:         Log,
	heartbeats:  u64,
	// lacd's clock: nanoseconds since it started.
	uptime_ns:   i64,
	// The most of the records one reply holds.
	max_bytes:   int,
}

@(private = "file")
start_run :: proc(r: ^Run, session: u64 = 2) {
	assert(ed25519.private_key_generate(&r.private_key))
	key: [KEY_SIZE]u8
	ed25519.private_key_public_bytes(&r.private_key, key[:])
	r.key = strings.clone(to_hex(key[:]), context.temp_allocator)
	log_init(&r.log, key[:], session, 1 << 20, context.temp_allocator)
	r.uptime_ns = 1_000_000
	r.max_bytes = 1 << 16
}

@(private = "file")
add :: proc(r: ^Run, records: ..string) {
	for record in records {
		log_append(&r.log, record)
	}
}

// Time passing on lacd's clock, with no heartbeat.
@(private = "file")
wait :: proc(r: ^Run, ms: i64) {
	r.uptime_ns += ms * 1_000_000
}

// A heartbeat `seconds` after the last one, every second by lacd's word,
// counting `dropped` events dropped since lacd started.
@(private = "file")
beat :: proc(r: ^Run, seconds: i64 = 1, skip: u64 = 0, dropped: i64 = 0) {
	r.heartbeats += 1 + skip
	r.uptime_ns += seconds * 1_000_000_000
	add(
		r,
		fmt.tprintf(
			`{{"version":1,"type":"heartbeat","count":%d,"uptime_ns":%d,"interval_s":1,"last_seq":null,"dropped":%d}}`,
			r.heartbeats, r.uptime_ns, dropped,
		),
	)
}

@(private = "file")
reply :: proc(r: ^Run, after: u64, nonce: string) -> string {
	text, ok := build_report(&r.log, &r.private_key, after, nonce, r.uptime_ns, r.max_bytes, context.temp_allocator)
	assert(ok)
	return text
}

// A new state, kept in the temporary allocator like the rest of a test.
@(private = "file")
new_state :: proc() -> State {
	return {
		version = STATE_VERSION,
		nonces = make([dynamic]State_Nonce, context.temp_allocator),
		challenges = make([dynamic]State_Challenge, context.temp_allocator),
	}
}

@(private = "file")
nonce_of :: proc(state: ^State, now: i64) -> string {
	nonce := fmt.tprintf("%032x", len(state.nonces) + 1 + int(now) * 1000)
	state_issue_nonce(state, nonce, now)
	return nonce
}

// Fetches what the state asks for next and checks it.
@(private = "file")
fetch_with :: proc(state: ^State, r: ^Run, now: i64, required: Requirements = {}) -> State_Report {
	nonce := nonce_of(state, now)
	return check_report(state, reply(r, state.last, nonce), "", required, now, context.temp_allocator)
}

@(private = "file")
IOMMU_CONFINING :: `{"units":["dmar0"],"groups":{"DMA-FQ":10},"passthrough":[],"dma_protection":null}`
@(private = "file")
IOMMU_PASSTHROUGH :: `{"units":["dmar0"],"groups":{"DMA-FQ":9,"identity":1},"passthrough":[{"device":"0000:00:09.0","id":"1234:11e8","class":"0x00ff00"}],"dma_protection":null}`

@(test)
a_report_needs_a_nonce_the_state_handed_out_once :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"platform"}`)
	state := new_state()

	never := check_report(&state, reply(&r, 0, "abcdef"), "", {}, 100, context.temp_allocator)
	testing.expect_value(t, never.problem, "nonce not issued")

	nonce := nonce_of(&state, 100)
	text := reply(&r, 0, nonce)
	first := check_report(&state, text, "", {}, 101, context.temp_allocator)
	testing.expect_value(t, first.problem, "")
	testing.expect(t, first.valid)

	// The same reply again, as a replay would be: the state has moved on,
	// and the nonce was used.
	state.last = 0
	state.chain = ""
	again := check_report(&state, text, "", {}, 102, context.temp_allocator)
	testing.expect_value(t, again.problem, "nonce already used")

	late := nonce_of(&state, 200)
	expired := check_report(&state, reply(&r, 0, late), "", {}, 200 + NONCE_LIFETIME + 1, context.temp_allocator)
	testing.expect_value(t, expired.problem, "nonce expired")

	// A nonce the receiver names must be the one answered.
	named := nonce_of(&state, 300)
	other := check_report(&state, reply(&r, 0, named), "ffff", {}, 300, context.temp_allocator)
	testing.expect_value(t, other.problem, "not an answer to this nonce")
}

// With a state, as without: a record of a version lac-verify does not know,
// or without one, fails the reply, and the state stays where it was.
@(test)
a_record_of_a_version_lac_verify_does_not_know_fails_the_reply :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"platform"}`)
	state := new_state()
	first := fetch_with(&state, &r, 10)
	testing.expect_value(t, first.problem, "")

	add(&r, `{"version":1,"type":"test","number":2}`, `{"version":2,"type":"heartbeat","count":1}`)
	newer := fetch_with(&state, &r, 11)
	testing.expect_value(t, newer.problem, "record 3 (heartbeat) has version 2, which this lac-verify does not know")
	testing.expect(t, !newer.valid)
	testing.expect_value(t, state.last, 1)

	r2: Run
	start_run(&r2)
	add(&r2, `{"version":1,"type":"platform"}`, `{"type":"heartbeat","count":1}`)
	other := new_state()
	unversioned := fetch_with(&other, &r2, 10)
	testing.expect_value(t, unversioned.problem, "record 2 (heartbeat) has no version")
	testing.expect_value(t, other.last, 0)
	testing.expect_value(t, other.key, "")
}

@(test)
handed_out_nonces_are_bounded :: proc(t: ^testing.T) {
	state := new_state()
	for i in 0 ..< MAX_NONCES + 5 {
		state_issue_nonce(&state, fmt.tprintf("%x", i + 1), 10)
	}
	testing.expect_value(t, len(state.nonces), MAX_NONCES)
	testing.expect_value(t, state.nonces[0].nonce, "6")
	// Old ones are forgotten when the next is handed out.
	state_issue_nonce(&state, "aa", 10 + NONCE_LIFETIME + 1)
	testing.expect_value(t, len(state.nonces), 1)
}

@(test)
later_reports_continue_from_the_state :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"platform"}`, `{"version":1,"type":"test","number":2}`)
	state := new_state()
	first := fetch_with(&state, &r, 10)
	testing.expect(t, first.valid && first.continuous)
	testing.expect_value(t, state.last, 2)
	testing.expect_value(t, state.key, r.key)

	add(&r, `{"version":1,"type":"test","number":3}`)
	later := fetch_with(&state, &r, 11)
	testing.expect_value(t, later.problem, "")
	testing.expect(t, later.continuous)
	testing.expect_value(t, later.first, 3)
	testing.expect_value(t, state.last, 3)

	// A reply that is not for where the state left off.
	nonce := nonce_of(&state, 12)
	stale := check_report(&state, reply(&r, 1, nonce), "", {}, 12, context.temp_allocator)
	testing.expect_value(t, stale.problem, "not an answer to this request")

	// One whose chain does not join the last one's, leaving the state as
	// it was.
	saved := state.chain
	state.chain = strings.repeat("0", 64, context.temp_allocator)
	broken := fetch_with(&state, &r, 13)
	testing.expect_value(t, broken.problem, "chain does not continue the last report")
	testing.expect_value(t, state.last, 3)
	state.chain = saved
}

@(test)
a_new_key_is_a_restart :: proc(t: ^testing.T) {
	old: Run
	start_run(&old)
	add(&old, `{"version":1,"type":"platform"}`)
	state := new_state()
	testing.expect(t, fetch_with(&state, &old, 10).valid)

	restarted: Run
	start_run(&restarted)
	add(&restarted, `{"version":1,"type":"platform"}`, `{"version":1,"type":"test"}`)

	// Asked for what comes after the last record of the old run.
	midway := fetch_with(&state, &restarted, 11)
	testing.expect(t, !midway.valid)
	testing.expect_value(t, midway.problem, "lacd restarted, ask from 0")
	testing.expect_value(t, midway.previous_key, old.key)
	testing.expect_value(t, midway.key, restarted.key)
	testing.expect_value(t, state.key, old.key)

	// Asked from the start.
	state.last = 0
	from_start := fetch_with(&state, &restarted, 12)
	testing.expect_value(t, from_start.problem, "")
	testing.expect(t, from_start.valid)
	testing.expect_value(t, from_start.previous_key, old.key)
	testing.expect_value(t, from_start.key, restarted.key)
	testing.expect_value(t, state.key, restarted.key)
	testing.expect_value(t, state.last, 2)

	b := strings.builder_make(context.temp_allocator)
	write_state_facts(&b, from_start)
	testing.expect(t, strings.has_prefix(strings.to_string(b), fmt.tprintf(`,"restarted":{{"previous_key":"%s","key":"%s"}}`, old.key, restarted.key)))
}

@(test)
a_new_session_is_followed_from_its_start :: proc(t: ^testing.T) {
	r: Run
	start_run(&r, 2)
	add(&r, `{"version":1,"type":"platform"}`)
	state := new_state()
	testing.expect(t, fetch_with(&state, &r, 10).valid)

	// The game registered again with the same lacd: same key, new log.
	again := r
	key: [KEY_SIZE]u8
	from_hex(r.key, key[:])
	log_init(&again.log, key[:], 5, 1 << 20, context.temp_allocator)
	add(&again, `{"version":1,"type":"platform"}`)
	state.last = 0
	result := fetch_with(&state, &again, 11)
	testing.expect_value(t, result.problem, "")
	testing.expect_value(t, result.previous_session, 2)
	testing.expect_value(t, state.session, 5)
	b := strings.builder_make(context.temp_allocator)
	write_state_facts(&b, result)
	testing.expect(t, strings.has_prefix(strings.to_string(b), `,"new_session":{"previous_session":2,"session":5}`))
}

@(test)
heartbeats_are_followed_across_reports :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"platform","iommu":null}`)
	state := new_state()

	none := fetch_with(&state, &r, 1000, {.Heartbeat})
	testing.expect(t, none.valid)
	testing.expect_value(t, none.heartbeat.count, 0)
	testing.expect_value(t, none.heartbeat.seconds_since, -1)
	testing.expect_value(t, none.unmet, Requirements{.Heartbeat})

	beat(&r)
	beat(&r)
	beat(&r)
	steady := fetch_with(&state, &r, 1003, {.Heartbeat})
	testing.expect_value(t, steady.heartbeat.count, 3)
	testing.expect_value(t, steady.heartbeat.interval_s, 1)
	testing.expect_value(t, steady.heartbeat.gap, 0)
	testing.expect_value(t, steady.heartbeat.longest_ms, 1000)
	testing.expect_value(t, steady.heartbeat.seconds_since, 0)
	testing.expect_value(t, steady.unmet, Requirements{})

	// Nothing new for a while, on lacd's clock.
	add(&r, `{"version":1,"type":"test"}`)
	wait(&r, HEARTBEAT_TOLERANCE * 1000)
	quiet := fetch_with(&state, &r, 1004, {.Heartbeat})
	testing.expect_value(t, quiet.heartbeat.seconds_since, 2)
	testing.expect_value(t, quiet.heartbeat.longest_ms, -1)
	testing.expect_value(t, quiet.unmet, Requirements{})
	add(&r, `{"version":1,"type":"test"}`)
	wait(&r, 1000)
	stopped := fetch_with(&state, &r, 1005, {.Heartbeat})
	testing.expect_value(t, stopped.heartbeat.count, 3)
	testing.expect_value(t, stopped.heartbeat.seconds_since, 3)
	testing.expect_value(t, stopped.unmet, Requirements{.Heartbeat})
	// Without asking, it is only a fact.
	add(&r, `{"version":1,"type":"test"}`)
	testing.expect_value(t, fetch_with(&state, &r, 1010).unmet, Requirements{})

	// lacd was held up: the next one came 5 s after the one before, on
	// its own clock, though it is here now.
	beat(&r, 5 - HEARTBEAT_TOLERANCE - 1)
	paused := fetch_with(&state, &r, 1011, {.Heartbeat})
	testing.expect_value(t, paused.heartbeat.count, 4)
	testing.expect_value(t, paused.heartbeat.longest_ms, 5000)
	testing.expect_value(t, paused.heartbeat.seconds_since, 0)
	testing.expect_value(t, paused.unmet, Requirements{.Heartbeat})

	// Heartbeats whose records are missing count as a gap, and on time if
	// they were.
	beat(&r, 3, 2)
	skipped := fetch_with(&state, &r, 1012, {.Heartbeat})
	testing.expect_value(t, skipped.heartbeat.count, 7)
	testing.expect_value(t, skipped.heartbeat.gap, 2)
	testing.expect_value(t, skipped.heartbeat.longest_ms, 1000)
	testing.expect_value(t, skipped.unmet, Requirements{})
}

// lacd's heartbeats stop while it still answers: the first reply it builds
// more than two intervals after the last heartbeat shows it, however soon
// the receiver asks. The receiver's clock stands still here.
@(test)
a_stopped_heartbeat_is_unmet_in_the_first_reply_after_two_intervals :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	beat(&r)
	beat(&r)
	state := new_state()
	testing.expect_value(t, fetch_with(&state, &r, 100, {.Heartbeat}).unmet, Requirements{})

	add(&r, `{"version":1,"type":"test"}`)
	wait(&r, HEARTBEAT_TOLERANCE * 1000)
	due := fetch_with(&state, &r, 100, {.Heartbeat})
	testing.expect_value(t, due.heartbeat.since_ms, HEARTBEAT_TOLERANCE * 1000)
	testing.expect_value(t, due.unmet, Requirements{})

	// A millisecond later, in a reply with nothing new.
	wait(&r, 1)
	late := fetch_with(&state, &r, 100, {.Heartbeat})
	testing.expect_value(t, late.first, late.last + 1)
	testing.expect_value(t, late.heartbeat.count, 2)
	testing.expect_value(t, late.heartbeat.since_ms, HEARTBEAT_TOLERANCE * 1000 + 1)
	testing.expect_value(t, late.heartbeat.seconds_since, HEARTBEAT_TOLERANCE)
	testing.expect_value(t, late.unmet, Requirements{.Heartbeat})
	b := strings.builder_make(context.temp_allocator)
	write_state_facts(&b, late)
	testing.expect_value(t, strings.to_string(b), `,"heartbeat":{"count":2,"interval_s":1,"gap":0,"longest_ms":null,"seconds_since":2,"dropped":0}`)

	// The heartbeat that comes at last says how late it was, and the one
	// after it on time meets it again.
	beat(&r, 0)
	resumed := fetch_with(&state, &r, 100, {.Heartbeat})
	testing.expect_value(t, resumed.heartbeat.seconds_since, 0)
	testing.expect_value(t, resumed.heartbeat.longest_ms, HEARTBEAT_TOLERANCE * 1000 + 1)
	testing.expect_value(t, resumed.unmet, Requirements{.Heartbeat})
	beat(&r)
	testing.expect_value(t, fetch_with(&state, &r, 100, {.Heartbeat}).unmet, Requirements{})
}

// A reply that stops short of lacd's newest record may leave out a later
// heartbeat, so how long ago the last one came is only said of a reply that
// reaches the newest record.
@(test)
a_reply_that_stops_short_does_not_say_how_long_ago :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	r.max_bytes = 4096
	padding := strings.repeat("x", 500, context.temp_allocator)
	for i in 0 ..< 60 {
		add(&r, fmt.tprintf(`{{"version":1,"type":"test","padding":"%s"}}`, padding))
		if i % 5 == 4 {
			beat(&r)
		}
	}
	state := new_state()
	replies := 0
	for {
		result := fetch_with(&state, &r, 100, {.Heartbeat})
		testing.expect_value(t, result.problem, "")
		replies += 1
		if result.last < result.latest {
			testing.expect_value(t, result.heartbeat.seconds_since, -1)
			testing.expect_value(t, result.unmet, Requirements{})
			continue
		}
		testing.expect_value(t, result.heartbeat.count, 12)
		testing.expect_value(t, result.heartbeat.seconds_since, 0)
		testing.expect_value(t, result.unmet, Requirements{})
		break
	}
	testing.expect(t, replies > 2)
}

// Each heartbeat counts the events dropped since lacd started. With a
// state, no-drops is unmet in the reply whose heartbeats count more than
// the ones before, and met again after.
@(test)
a_drop_is_unmet_in_the_reply_that_shows_it :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	beat(&r)
	state := new_state()
	first := fetch_with(&state, &r, 10, {.No_Drops})
	testing.expect_value(t, first.heartbeat.dropped, 0)
	testing.expect_value(t, first.unmet, Requirements{})

	beat(&r, dropped = 3)
	beat(&r, dropped = 3)
	dropped := fetch_with(&state, &r, 11, {.No_Drops, .Heartbeat})
	testing.expect_value(t, dropped.heartbeat.dropped, 3)
	testing.expect_value(t, dropped.unmet, Requirements{.No_Drops})
	b := strings.builder_make(context.temp_allocator)
	write_state_facts(&b, dropped)
	testing.expect(t, strings.has_suffix(strings.to_string(b), `,"seconds_since":0,"dropped":3}`))

	// No more since: met again, with a heartbeat and without one.
	beat(&r, dropped = 3)
	testing.expect_value(t, fetch_with(&state, &r, 12, {.No_Drops}).unmet, Requirements{})
	add(&r, `{"version":1,"type":"test"}`)
	quiet := fetch_with(&state, &r, 13, {.No_Drops})
	testing.expect_value(t, quiet.heartbeat.dropped, 3)
	testing.expect_value(t, quiet.unmet, Requirements{})

	// The heartbeat that counted them was lost; the next one still shows
	// them, since it counts from lacd's start.
	beat(&r, skip = 1, dropped = 5)
	skipped := fetch_with(&state, &r, 14, {.No_Drops})
	testing.expect_value(t, skipped.heartbeat.gap, 1)
	testing.expect_value(t, skipped.unmet, Requirements{.No_Drops})

	// A count lacd could not read may hide a drop.
	r.heartbeats += 1
	r.uptime_ns += 1_000_000_000
	add(&r, fmt.tprintf(`{{"version":1,"type":"heartbeat","count":%d,"uptime_ns":%d,"interval_s":1,"dropped":null}}`, r.heartbeats, r.uptime_ns))
	testing.expect_value(t, fetch_with(&state, &r, 15, {.No_Drops}).unmet, Requirements{.No_Drops})
	beat(&r, dropped = 5)
	testing.expect_value(t, fetch_with(&state, &r, 16, {.No_Drops}).unmet, Requirements{})

	// Without asking, it is only a fact.
	beat(&r, dropped = 9)
	unasked := fetch_with(&state, &r, 17)
	testing.expect_value(t, unasked.heartbeat.dropped, 9)
	testing.expect_value(t, unasked.unmet, Requirements{})
}

// The first reply of a run of lacd shows the drops since it started; a
// restarted lacd counts from 0 again.
@(test)
drops_are_counted_from_the_start_of_a_run :: proc(t: ^testing.T) {
	old: Run
	start_run(&old)
	beat(&old, dropped = 2)
	state := new_state()
	testing.expect_value(t, fetch_with(&state, &old, 10, {.No_Drops}).unmet, Requirements{.No_Drops})
	testing.expect_value(t, state.heartbeat.dropped, 2)

	restarted: Run
	start_run(&restarted)
	beat(&restarted, dropped = 1)
	state.last = 0
	result := fetch_with(&state, &restarted, 20, {.No_Drops})
	testing.expect_value(t, result.previous_key, old.key)
	testing.expect_value(t, result.heartbeat.dropped, 1)
	testing.expect_value(t, result.unmet, Requirements{.No_Drops})
	beat(&restarted, dropped = 1)
	testing.expect_value(t, fetch_with(&state, &restarted, 21, {.No_Drops}).unmet, Requirements{})
}

// A new session of the same lacd sees the drops counted before it began in
// its first heartbeat; they are not new.
@(test)
drops_before_a_new_session_of_the_same_run_are_not_new :: proc(t: ^testing.T) {
	r: Run
	start_run(&r, 2)
	beat(&r, dropped = 5)
	state := new_state()
	testing.expect_value(t, fetch_with(&state, &r, 10, {.No_Drops}).unmet, Requirements{.No_Drops})

	again := r
	key: [KEY_SIZE]u8
	from_hex(r.key, key[:])
	log_init(&again.log, key[:], 5, 1 << 20, context.temp_allocator)
	beat(&again, dropped = 5)
	state.last = 0
	result := fetch_with(&state, &again, 11, {.No_Drops})
	testing.expect_value(t, result.problem, "")
	testing.expect_value(t, result.previous_session, 2)
	testing.expect_value(t, result.heartbeat.dropped, 5)
	testing.expect_value(t, result.unmet, Requirements{})

	// One more drop in the new session is.
	beat(&again, dropped = 6)
	testing.expect_value(t, fetch_with(&state, &again, 12, {.No_Drops}).unmet, Requirements{.No_Drops})
}

// lacd's count only goes up, so a heartbeat whose count does not is not
// one lacd sent: it neither takes the state back nor counts as recent.
@(test)
a_heartbeat_that_does_not_count_up_is_passed_over :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(
		&r,
		`{"version":1,"type":"heartbeat","count":5,"uptime_ns":5000000000,"interval_s":1}`,
		`{"version":1,"type":"heartbeat","count":3,"uptime_ns":6000000000,"interval_s":1}`,
	)
	r.uptime_ns = 6_000_000_000
	state := new_state()
	result := fetch_with(&state, &r, 100, {.Heartbeat})
	testing.expect_value(t, result.problem, "")
	testing.expect_value(t, result.heartbeat.count, 5)
	testing.expect_value(t, state.heartbeat.count, 5)
	testing.expect_value(t, state.heartbeat.uptime_ns, 5_000_000_000)

	// Nor in a later reply, where it would make the heartbeat look fresh.
	add(&r, `{"version":1,"type":"heartbeat","count":5,"uptime_ns":7000000000,"interval_s":1}`)
	r.uptime_ns = (5 + HEARTBEAT_TOLERANCE + 1) * 1_000_000_000
	later := fetch_with(&state, &r, 101, {.Heartbeat})
	testing.expect_value(t, later.problem, "")
	testing.expect_value(t, later.heartbeat.count, 5)
	testing.expect_value(t, later.heartbeat.seconds_since, HEARTBEAT_TOLERANCE + 1)
	testing.expect_value(t, later.unmet, Requirements{.Heartbeat})
}

// A restarted lacd counts from 1 again, and is followed from there.
@(test)
heartbeats_are_followed_after_a_restart :: proc(t: ^testing.T) {
	old: Run
	start_run(&old)
	for _ in 0 ..< 5 {
		beat(&old)
	}
	state := new_state()
	testing.expect_value(t, fetch_with(&state, &old, 10).heartbeat.count, 5)

	restarted: Run
	start_run(&restarted)
	beat(&restarted)
	beat(&restarted)
	state.last = 0
	result := fetch_with(&state, &restarted, 20, {.Heartbeat})
	testing.expect_value(t, result.problem, "")
	testing.expect_value(t, result.previous_key, old.key)
	testing.expect_value(t, result.heartbeat.count, 2)
	testing.expect_value(t, result.heartbeat.gap, 0)
	testing.expect_value(t, result.heartbeat.seconds_since, 0)
	testing.expect_value(t, result.unmet, Requirements{})
	testing.expect_value(t, state.heartbeat.count, 2)
}

@(test)
a_heartbeat_without_an_interval_does_not_meet_the_requirement :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"heartbeat","count":1,"uptime_ns":5}`)
	state := new_state()
	result := fetch_with(&state, &r, 10, {.Heartbeat})
	testing.expect_value(t, result.heartbeat.count, 1)
	testing.expect_value(t, result.unmet, Requirements{.Heartbeat})
}

@(test)
what_was_said_of_the_iommu_carries_over :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, fmt.tprintf(`{{"version":1,"type":"platform","iommu":%s}}`, IOMMU_PASSTHROUGH))
	state := new_state()
	testing.expect_value(t, fetch_with(&state, &r, 10, {.Iommu}).unmet, Requirements{.Iommu})
	testing.expect_value(t, state.iommu, "unmet")

	// A later report that says nothing new: still in passthrough, as far
	// as anyone knows. (Without a state this counts as met.)
	add(&r, `{"version":1,"type":"test"}`)
	testing.expect_value(t, fetch_with(&state, &r, 11, {.Iommu}).unmet, Requirements{.Iommu})

	add(&r, fmt.tprintf(`{{"version":1,"type":"kernel_state","iommu":%s}}`, IOMMU_CONFINING))
	testing.expect_value(t, fetch_with(&state, &r, 12, {.Iommu}).unmet, Requirements{})
	add(&r, `{"version":1,"type":"test"}`)
	testing.expect_value(t, fetch_with(&state, &r, 13, {.Iommu}).unmet, Requirements{})
	testing.expect_value(t, state.iommu, "met")
}

@(test)
an_attestation_needs_the_state_s_key_and_a_nonce_it_handed_out :: proc(t: ^testing.T) {
	values := some_registers()
	state := new_state()
	nonce := nonce_of(&state, 10)
	q := make_quote(nonce, values, values)

	testing.expect_value(t, check_attestation(&state, q.record, "", 10, context.temp_allocator).problem, "no report checked yet")
	state.key = q.key

	unknown := make_quote("abcdef", values, values)
	testing.expect_value(t, check_attestation(&state, unknown.record, "", 10, context.temp_allocator).problem, "nonce not issued")

	first := check_attestation(&state, q.record, "", 10, context.temp_allocator)
	testing.expect_value(t, first.problem, "")
	testing.expect(t, first.valid)
	testing.expect(t, !first.activated)
	testing.expect(t, first.previous == nil)
	testing.expect_value(t, state.ak, q.ak)
	testing.expect_value(t, state.reset_count, 7)

	replayed := check_attestation(&state, q.record, "", 11, context.temp_allocator)
	testing.expect_value(t, replayed.problem, "nonce already used")

	// The TPM key is now the one expected.
	another_nonce := nonce_of(&state, 12)
	other_tpm := make_quote(another_nonce, values, values)
	testing.expect_value(t, check_attestation(&state, other_tpm.record, "", 12, context.temp_allocator).problem, "signed by a different TPM key")
}

// The state keeps the EK's name, which a state of the same version written
// by a lac-verify that did not keep it does not have, and the next
// attestation's verdict names it.
@(test)
the_state_keeps_the_ek_s_name :: proc(t: ^testing.T) {
	state := new_state()
	attested: State_Attestation
	state_record_ek(&state, &attested, {certificate = "x509:aa", id = "spki:bb", verified = true, public = "0001"})
	testing.expect_value(t, state.ek_id, "spki:bb")
	kept, ok := state_parse(state_format(state, context.temp_allocator), context.temp_allocator)
	testing.expect(t, ok)
	testing.expect_value(t, kept.ek_id, "spki:bb")

	older, older_ok := state_parse(`{"version":2,"ek_certificate":"x509:aa","ek_verified":true}`, context.temp_allocator)
	testing.expect(t, older_ok)
	testing.expect_value(t, older.ek_certificate, "x509:aa")
	testing.expect_value(t, older.ek_id, "")

	result := State_Attestation {
		previous = Previous_Attestation{reset_count = 1, ek_certificate = "x509:aa", ek_id = "spki:bb", ek_verified = true},
		checkpoint = "agreed",
	}
	b := strings.builder_make(context.temp_allocator)
	write_attestation_facts(&b, result)
	testing.expect_value(
		t,
		strings.to_string(b),
		`,"activated":false,"previous":{"reset_count":1,"restart_count":0,"certificate":"x509:aa","id":"spki:bb","verified":true},"checkpoint":"agreed"`,
	)

	// Where the state has no name for the EK, the verdict says null.
	result.previous = Previous_Attestation{reset_count = 1, ek_certificate = "x509:aa", ek_verified = true}
	strings.builder_reset(&b)
	write_attestation_facts(&b, result)
	testing.expect_value(
		t,
		strings.to_string(b),
		`,"activated":false,"previous":{"reset_count":1,"restart_count":0,"certificate":"x509:aa","id":null,"verified":true},"checkpoint":"agreed"`,
	)
}

@(private = "file")
activation_reply :: proc(secret: string) -> string {
	bytes := make([]u8, len(secret) / 2, context.temp_allocator)
	assert(from_hex(secret, bytes))
	b := strings.builder_make(context.temp_allocator)
	write_activation(&b, bytes)
	return strings.to_string(b)
}

@(test)
an_answered_challenge_is_remembered :: proc(t: ^testing.T) {
	state := new_state()
	state.ak = "04aa"
	_, problem := check_state_activation(&state, activation_reply("00"), 10)
	testing.expect_value(t, problem, "no challenge outstanding")

	state_issue_challenge(&state, "0102", 10)
	state_issue_challenge(&state, "0304", 10)
	_, problem = check_state_activation(&state, activation_reply("0506"), 11)
	testing.expect_value(t, problem, "secret does not match")
	testing.expect_value(t, state.activated, "")

	ak: string
	ak, problem = check_state_activation(&state, activation_reply("0304"), 11)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, ak, "04aa")
	testing.expect_value(t, state.activated, "04aa")
	testing.expect_value(t, len(state.challenges), 1)

	// An answer is good once, and not for long.
	_, problem = check_state_activation(&state, activation_reply("0304"), 12)
	testing.expect_value(t, problem, "secret does not match")
	_, problem = check_state_activation(&state, activation_reply("0102"), 10 + CHALLENGE_LIFETIME + 1)
	testing.expect_value(t, problem, "no challenge outstanding")
}

// An activation counts for the TPM key and the EK it was made for, both.
// The machine sends the EK unsigned, so it could keep its TPM key and send
// another TPM's EK, and its certificate, after answering a challenge with
// its own: that attestation is not activated, and needs a challenge of its
// own.
@(test)
an_activation_counts_only_for_the_ek_it_was_made_for :: proc(t: ^testing.T) {
	state := new_state()
	EK_A :: Ek_Check{verified = true, public = "000a", id = "spki:aa"}
	EK_B :: Ek_Check{verified = true, public = "000b", id = "spki:bb"}

	// Attested with EK A, then a challenge for it answered.
	state.ak = "04aa"
	first := State_Attestation{attestation = {ak = "04aa"}}
	state_record_ek(&state, &first, EK_A)
	testing.expect(t, !first.activated)
	state_issue_challenge(&state, "0102", 10)
	testing.expect_value(t, state.challenges[0].ek, "000a")
	ak, problem := check_state_activation(&state, activation_reply("0102"), 11)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, ak, "04aa")
	testing.expect_value(t, state.activated_ek, "000a")

	again := State_Attestation{attestation = {ak = "04aa"}}
	state_record_ek(&state, &again, EK_A)
	testing.expect(t, again.activated)

	// The same TPM key with EK B.
	swapped := State_Attestation{attestation = {ak = "04aa"}}
	state_record_ek(&state, &swapped, EK_B)
	testing.expect(t, !swapped.activated)
	testing.expect_value(t, state.ek_id, "spki:bb")

	// Nor another TPM key with EK A, nor an attestation with no EK.
	other_ak := State_Attestation{attestation = {ak = "04bb"}}
	state_record_ek(&state, &other_ak, EK_A)
	testing.expect(t, !other_ak.activated)
	no_ek := State_Attestation{attestation = {ak = "04aa"}}
	state_record_ek(&state, &no_ek, {problem = "no endorsement key"})
	testing.expect(t, !no_ek.activated)

	// A challenge for EK B, once answered, counts for B.
	state_record_ek(&state, &swapped, EK_B)
	state_issue_challenge(&state, "0304", 12)
	_, problem = check_state_activation(&state, activation_reply("0304"), 13)
	testing.expect_value(t, problem, "")
	state_record_ek(&state, &swapped, EK_B)
	testing.expect(t, swapped.activated)
}

// A state written by a lac-verify that did not keep an activation's EK has a
// TPM key activated and no EK: that counts for no EK, until a new challenge
// is answered.
@(test)
an_activation_kept_without_its_ek_counts_for_none :: proc(t: ^testing.T) {
	older, ok := state_parse(
		`{"version":2,"ak":"04aa","ek_public":"000a","activated":"04aa","challenges":[{"answer":"0102","ak":"04aa","issued":10}]}`,
		context.temp_allocator,
	)
	testing.expect(t, ok)
	result := State_Attestation{attestation = {ak = "04aa"}}
	state_record_ek(&older, &result, {public = "000a"})
	testing.expect(t, !result.activated)

	// Nor does a challenge kept without its EK, once answered.
	_, problem := check_state_activation(&older, activation_reply("0102"), 11)
	testing.expect_value(t, problem, "")
	state_record_ek(&older, &result, {public = "000a"})
	testing.expect(t, !result.activated)
}

// A reply that is not an answer at all says nothing of any challenge, and
// leaves them all outstanding.
@(test)
a_malformed_answer_leaves_the_challenges :: proc(t: ^testing.T) {
	state := new_state()
	state.ak = "04aa"
	state_issue_challenge(&state, "0102", 10)
	state_issue_challenge(&state, "0304", 10)
	for reply in ([]string{"", "not an answer\n", `{"version":1,"type":"other"}`}) {
		_, problem := check_state_activation(&state, reply, 11)
		testing.expect_value(t, problem, "malformed")
		testing.expect_value(t, len(state.challenges), 2)
		testing.expect_value(t, state.challenges[0].answer, "0102")
		testing.expect_value(t, state.challenges[1].answer, "0304")
		testing.expect_value(t, state.activated, "")
	}
	ak, problem := check_state_activation(&state, activation_reply("0102"), 12)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, ak, "04aa")
}

@(test)
a_state_survives_being_written_and_read :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"platform","iommu":null}`)
	beat(&r)
	state := new_state()
	testing.expect(t, fetch_with(&state, &r, 10).valid)
	state_issue_challenge(&state, "0102", 10)

	text := state_format(state, context.temp_allocator)
	read, ok := state_parse(text, context.temp_allocator)
	testing.expect(t, ok)
	testing.expect_value(t, state_format(read, context.temp_allocator), text)
	testing.expect_value(t, read.heartbeat.count, 1)

	_, ok = state_parse(`{"version":99}`, context.temp_allocator)
	testing.expect(t, !ok)
	_, ok = state_parse(`not json`, context.temp_allocator)
	testing.expect(t, !ok)
}

@(test)
the_state_keeps_an_attested_checkpoint_until_a_report_reaches_it :: proc(t: ^testing.T) {
	r: Run
	start_run(&r)
	add(&r, `{"version":1,"type":"test"}`, `{"version":1,"type":"test"}`)
	state := new_state()
	testing.expect(t, fetch_with(&state, &r, 10).valid)

	// An attestation of record 4, which the receiver has not fetched yet.
	add(&r, `{"version":1,"type":"test"}`, `{"version":1,"type":"test"}`)
	state.checkpoint_last = 4
	state.checkpoint_chain = strings.clone(to_hex(r.log.chain[:]), context.temp_allocator)
	add(&r, `{"version":1,"type":"test"}`)

	// Records that continue the ones fetched but disagree with it, signed
	// with a copy of the key.
	forged: Run
	forged.private_key = r.private_key
	forged.key = r.key
	forged.uptime_ns = r.uptime_ns
	forged.max_bytes = r.max_bytes
	key: [KEY_SIZE]u8
	ed25519.private_key_public_bytes(&r.private_key, key[:])
	log_init(&forged.log, key[:], 2, 1 << 20, context.temp_allocator)
	add(&forged, `{"version":1,"type":"test"}`, `{"version":1,"type":"test"}`, `{"version":1,"type":"other"}`, `{"version":1,"type":"test"}`, `{"version":1,"type":"test"}`)
	refused := fetch_with(&state, &forged, 11)
	testing.expect_value(t, refused.problem, "records do not match the attested checkpoint")
	testing.expect_value(t, state.last, 2)

	reached := fetch_with(&state, &r, 12)
	testing.expect_value(t, reached.problem, "")
	testing.expect(t, reached.checkpoint)
	testing.expect_value(t, state.checkpoint_chain, "")

	// One a report has not reached yet stays.
	state.checkpoint_last = 10
	state.checkpoint_chain = strings.repeat("cc", 32, context.temp_allocator)
	add(&r, `{"version":1,"type":"test"}`)
	short := fetch_with(&state, &r, 13)
	testing.expect(t, short.valid)
	testing.expect(t, !short.checkpoint)
	testing.expect_value(t, state.checkpoint_last, 10)

	// And one that a report reaches and disagrees with makes it invalid.
	for _ in 0 ..< 5 {
		add(&r, `{"version":1,"type":"test"}`)
	}
	before := state.last
	wrong := fetch_with(&state, &r, 14)
	testing.expect_value(t, wrong.problem, "records do not match the attested checkpoint")
	testing.expect_value(t, state.last, before)
}

@(test)
an_attestation_s_checkpoint_is_checked_or_kept :: proc(t: ^testing.T) {
	values := some_registers()
	// make_quote's checkpoint: session 2, record 4, chain cc00…00cc.
	attested_chain := strings.concatenate({"cc", strings.repeat("00", 30, context.temp_allocator), "cc"}, context.temp_allocator)

	attest_with :: proc(state: ^State, values: []Digest, now: i64) -> State_Attestation {
		nonce := nonce_of(state, now)
		q := make_quote(nonce, values, values)
		state.key = q.key
		state.ak = ""
		return check_attestation(state, q.record, "", now, context.temp_allocator)
	}

	state := new_state()
	state.session, state.last, state.chain = 2, 4, attested_chain
	testing.expect_value(t, attest_with(&state, values, 10).checkpoint, "agreed")
	testing.expect_value(t, state.checkpoint_chain, "")

	state.chain = strings.repeat("dd", 32, context.temp_allocator)
	testing.expect_value(t, attest_with(&state, values, 11).problem, "records do not match the attested checkpoint")

	state.last, state.chain = 3, strings.repeat("dd", 32, context.temp_allocator)
	testing.expect_value(t, attest_with(&state, values, 12).checkpoint, "pending")
	testing.expect_value(t, state.checkpoint_last, 4)
	testing.expect_value(t, state.checkpoint_chain, attested_chain)

	state.checkpoint_last, state.checkpoint_chain = 0, ""
	state.last = 5
	testing.expect_value(t, attest_with(&state, values, 13).checkpoint, "unchecked")
	state.last, state.session = 3, 7
	testing.expect_value(t, attest_with(&state, values, 14).checkpoint, "unchecked")
	testing.expect_value(t, state.checkpoint_chain, "")
}
