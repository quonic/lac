// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Every record lacd prints also goes into the log of each session it
// concerns, from which a game can fetch it, signed, to pass on to whoever
// judges it. The format and the checks are in the evidence package.
//
// A record is about one session, or about the machine as a whole. Records
// about the machine go to every session, and a session that registers later
// is given the ones from before it existed: what was loaded into the kernel
// an hour ago matters to a game started now.

import "core:container/queue"
import "core:crypto/ed25519"
import "core:fmt"
import "core:strings"

import "../evidence"

// How much of a session's records is kept for it to fetch.
SESSION_LOG_LIMIT :: 1 << 20
// Any local process may register, and each session has a log, so their
// number is bounded. A game and everything it starts is one session.
MAX_SESSIONS :: 64
// So that one user cannot take every session and keep other users' games
// from registering, each user may have only this many of them. Sessions are
// counted against the user that registered them: the uid the socket gives,
// or, for a process in a user namespace below lacd's, the user who owns that
// namespace, so that the many uids a user can have in a namespace of their
// own count as that one user. See session_user.
// Root counts as a user like any other: much that runs as root is confined,
// by a bounded set of capabilities or by SELinux, and an exemption would let
// any of it take every session.
MAX_SESSIONS_PER_USER :: 8
// How much of the machine's records is kept for sessions yet to register.
HISTORY_LIMIT :: 1 << 20
// How much one reply carries; it must fit in one packet.
REPORT_MAX_BYTES :: 56 << 10

// What becomes of a record about the machine once it has been handed to the
// sessions that exist.
Retention :: enum {
	// Kept for later sessions until newer records push it out.
	History,
	// Kept for later sessions for as long as lacd runs.
	Pinned,
	// Not kept: of no use to a session that did not exist at the time.
	Passing,
}

Reports :: struct {
	private_key: ed25519.Private_Key,
	public_key:  [evidence.KEY_SIZE]u8,
	logs:        map[u64]^evidence.Log,
	// The user each session is counted against.
	owners:      map[u64]u32,
	pinned:      [dynamic]string,
	history:     queue.Queue(string),
	history_len: int,
}

// Makes the key this run of lacd signs with. It exists only in lacd's
// memory, so a new run has a new key.
reports_init :: proc(d: ^Daemon) {
	if !ed25519.private_key_generate(&d.reports.private_key) {
		die("make a signing key: no source of randomness")
	}
	ed25519.private_key_public_bytes(&d.reports.private_key, d.reports.public_key[:])
	queue.init(&d.reports.history)
}

// The version of the format of the records lacd prints, which every record
// carries as "version", first. It changes only when a field of a record
// changes its meaning or type, or is taken away; a new record type, event
// kind or field leaves it as it is. A report's statement has its own
// version (evidence.STATEMENT_VERSION). See docs/records.md.
RECORD_VERSION :: 1

// `line`, a record as written without its version, with its version put
// first. Every record goes through here, so none can be without one.
versioned :: proc(line: string) -> string {
	assert(strings.has_prefix(line, `{"type":"`))
	return fmt.tprintf(`{{"version":%d,%s`, RECORD_VERSION, line[1:])
}

// Prints a record and files it. `session` is the session it is about, or 0
// if it is about the machine. What happens to lacd itself concerns every
// game, so its session counts as the machine.
emit :: proc(d: ^Daemon, session: u64, record: string, retention := Retention.History) {
	line := versioned(record)
	fmt.println(line)

	r := &d.reports
	if session != 0 && session != LACD_SESSION {
		if log, ok := r.logs[session]; ok {
			evidence.log_append(log, line)
		}
		return
	}
	for _, log in r.logs {
		evidence.log_append(log, line)
	}
	switch retention {
	case .Passing:
	case .Pinned:
		append(&r.pinned, strings.clone(line))
	case .History:
		queue.push_back(&r.history, strings.clone(line))
		r.history_len += len(line)
		for r.history_len > HISTORY_LIMIT && queue.len(r.history) > 1 {
			oldest := queue.pop_front(&r.history)
			r.history_len -= len(oldest)
			delete(oldest)
		}
	}
}

emitf :: proc(d: ^Daemon, session: u64, format: string, args: ..any) {
	emit(d, session, fmt.tprintf(format, ..args))
}

Refusal :: enum {
	None,
	// lacd has MAX_SESSIONS already.
	Too_Many,
	// The user has MAX_SESSIONS_PER_USER already.
	Too_Many_Of_User,
}

// Starts the log of a new session of user `user` with what is known about
// the machine, unless there are too many sessions already. A user at their
// own limit is told so even if lacd is at its limit too, since it is that
// user's own sessions that would have to end.
open_log :: proc(d: ^Daemon, session: u64, user: u32) -> Refusal {
	r := &d.reports
	of_user := 0
	for _, owner in r.owners {
		if owner == user {
			of_user += 1
		}
	}
	if of_user >= MAX_SESSIONS_PER_USER {
		return .Too_Many_Of_User
	}
	if len(r.logs) >= MAX_SESSIONS {
		return .Too_Many
	}
	log := new(evidence.Log)
	evidence.log_init(log, r.public_key[:], session, SESSION_LOG_LIMIT)
	for line in r.pinned {
		evidence.log_append(log, line)
	}
	for i in 0 ..< queue.len(r.history) {
		evidence.log_append(log, queue.get(&r.history, i))
	}
	r.logs[session] = log
	r.owners[session] = user
	return .None
}

// Drops the log of a session none of whose processes are left.
close_log_if_over :: proc(d: ^Daemon, session: u64) {
	for _, p in d.processes {
		if p.session == session {
			return
		}
	}
	if log, ok := d.reports.logs[session]; ok {
		evidence.log_destroy(log)
		free(log)
		delete_key(&d.reports.logs, session)
	}
	delete_key(&d.reports.owners, session)
}

// The reply to "report <after> <nonce>" from a process of `session`.
report_reply :: proc(d: ^Daemon, session: u64, arguments: string) -> string {
	after_text, _, nonce := strings.partition(arguments, " ")
	after, ok := parse_decimal(after_text)
	if !ok || !evidence.valid_nonce(nonce) {
		return "error bad request"
	}
	log, found := d.reports.logs[session]
	if !found {
		return "error not registered"
	}
	report, built := evidence.build_report(
		log, &d.reports.private_key, after, nonce, now_ns(d), REPORT_MAX_BYTES, context.temp_allocator,
	)
	if !built {
		return "error no such record"
	}
	return report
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
