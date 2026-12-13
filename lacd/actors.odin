// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// An actor is a process that did something lac reports: asked for
// attach-level access to a game, aimed a performance event at one, loaded a
// module or an eBPF program, opened a way into kernel memory, or asked for
// one of lac's own eBPF objects. The first time one is seen, lacd reports
// which program it is running, that program's hash, and the same for the
// processes that started it. The kernel side supplies who the actor was and
// which file its program was, with that file's path; the rest is read from
// /proc, which any user could do.
//
// The record goes where the event it follows goes: to the session the actor
// reached into, or to every session for an event about the machine. One
// game is not told which programs reached into another.

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/linux"

// A process id can be reused; together with the start time it cannot.
Actor_Id :: struct {
	tgid:     u32,
	start_ns: u64,
}

// An actor as described to one session, or to all of them as session 0.
Described_Actor :: struct {
	using id: Actor_Id,
	session:  u64,
}

MAX_KNOWN_ACTORS :: 4096
MAX_ANCESTORS :: 4

// /proc/<pid>/stat gives start times in clock ticks, which are 1/100 s on
// every architecture Linux exposes them on.
NS_PER_CLOCK_TICK :: 10_000_000

// Describes `actor` to `session`, the session of the event it caused, or 0
// if that event is about the machine, unless it was described to it before.
// `exe_path` is the path of the actor's program, as the kernel side recorded
// it.
report_actor :: proc(d: ^Daemon, actor: ^Actor, session: u64, exe_path: string) {
	// What happens to lacd itself goes to every session, as the machine's
	// records do.
	session := 0 if session == LACD_SESSION else session
	id := Described_Actor{{actor.tgid, actor.start_ns}, session}
	if id in d.actors {
		return
	}
	if len(d.actors) >= MAX_KNOWN_ACTORS {
		clear(&d.actors)
	}
	d.actors[id] = {}

	exe, request := inspect_executable(d, actor.tgid, &actor.exe)
	// The actor may have exited and its id been reused while lacd looked.
	// Only trust what was found if the process is still the same one.
	_, start_ticks, alive := read_stat(actor.tgid)
	if !alive || start_ticks != actor.start_ns / NS_PER_CLOCK_TICK {
		drop_request(&request)
		exe, request = "", {problem = HASH_GONE}
	}
	// Gone, or running another program by now: look for the file where the
	// kernel side saw it.
	if no_digest_yet(request) && exe_path != "" {
		exe = strings.trim_suffix(exe_path, " (deleted)")
		request = look_at_recorded_file(d, actor.tgid, exe_path, &actor.exe)
	}

	r := begin_record(session)
	b := &r.text
	fmt.sbprintf(b, `{{"type":"actor","tgid":%d,"start_ns":%d,"comm":`, actor.tgid, actor.start_ns)
	write_json_string(b, actor.comm[:])
	fmt.sbprintf(b, `,"exe_dev":%d,"exe_ino":%d,"exe":`, actor.exe.dev, actor.exe.ino)
	write_json_string_or_null(b, exe)
	strings.write_byte(b, ',')
	write_digest(d, r, request)

	// The kernel recorded the parent, so the chain can be followed even if
	// the actor itself is gone.
	strings.write_string(b, `,"ancestors":[`)
	pid := actor.ppid
	for depth := 0; depth < MAX_ANCESTORS && pid > 1; depth += 1 {
		if depth > 0 {
			strings.write_byte(b, ',')
		}
		ancestor_exe, ancestor_request := inspect_executable(d, pid)
		fmt.sbprintf(b, `{{"tgid":%d,"exe":`, pid)
		write_json_string_or_null(b, ancestor_exe)
		strings.write_byte(b, ',')
		write_digest(d, r, ancestor_request)
		strings.write_byte(b, '}')

		parent, _, ok := read_stat(pid)
		if !ok {
			break
		}
		pid = parent
	}
	strings.write_string(b, "]}")
	finish_record(d, r)
}

// The program a process is running, and what it takes to name its hash.
// /proc/<pid>/exe leads to the file itself, even if it has been renamed or
// deleted since it started. With `expected`, a program that is not that file
// is not hashed.
inspect_executable :: proc(d: ^Daemon, pid: u32, expected: ^File_Identity = nil) -> (exe: string, request: Hash_Request) {
	link := fmt.ctprintf("/proc/%d/exe", pid)
	exe = strings.trim_suffix(read_link(link), " (deleted)")
	if exe == "" {
		return "", {problem = HASH_GONE}
	}
	return exe, look_at_file(d, link, expected)
}

// Where a symbolic link points, or "" if it cannot be read. The result lasts
// until the temporary allocator is next emptied.
read_link :: proc(link: cstring) -> string {
	buf := make([]u8, 4096, context.temp_allocator)
	n, errno := linux.readlink(link, buf)
	if errno != .NONE {
		return ""
	}
	return string(buf[:n])
}

// Parent and start time (in clock ticks since boot) of a process.
read_stat :: proc(pid: u32) -> (parent: u32, start_ticks: u64, ok: bool) {
	data, err := os.read_entire_file(fmt.tprintf("/proc/%d/stat", pid), context.temp_allocator)
	if err != nil {
		return
	}
	// The name is in parentheses and may itself contain spaces and
	// parentheses, so count fields from the last ')'. The state follows it.
	text := string(data)
	close := strings.last_index_byte(text, ')')
	if close < 0 {
		return
	}
	fields := strings.fields(text[close + 1:], context.temp_allocator)
	PARENT :: 1
	START_TIME :: 19
	if len(fields) <= START_TIME {
		return
	}
	parent_value := strconv.parse_u64_of_base(fields[PARENT], 10) or_return
	start_ticks = strconv.parse_u64_of_base(fields[START_TIME], 10) or_return
	return u32(parent_value), start_ticks, true
}
