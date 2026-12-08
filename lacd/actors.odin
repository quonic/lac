// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// An actor is a process that did something lac reports: asked for
// attach-level access to a game, aimed a performance event at one, loaded a
// module or an eBPF program, or opened a way into kernel memory. The first
// time one is seen, lacd reports which program it is running, that program's
// hash, and the same for the processes that started it. The kernel side
// supplies who the actor was and which file its program was, with that
// file's path; the rest is read from /proc, which any user could do.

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

MAX_KNOWN_ACTORS :: 4096
MAX_ANCESTORS :: 4

// /proc/<pid>/stat gives start times in clock ticks, which are 1/100 s on
// every architecture Linux exposes them on.
NS_PER_CLOCK_TICK :: 10_000_000

// `exe_path` is the path of the actor's program, as the kernel side recorded it.
report_actor :: proc(d: ^Daemon, actor: ^Actor, exe_path: string) {
	id := Actor_Id{actor.tgid, actor.start_ns}
	if id in d.actors {
		return
	}
	if len(d.actors) >= MAX_KNOWN_ACTORS {
		clear(&d.actors)
	}
	d.actors[id] = {}

	exe, digest, problem := inspect_executable(d, actor.tgid, &actor.exe)
	// The actor may have exited and its id been reused while lacd looked.
	// Only trust what was read if the process is still the same one.
	_, start_ticks, alive := read_stat(actor.tgid)
	if !alive || start_ticks != actor.start_ns / NS_PER_CLOCK_TICK {
		exe, digest, problem = "", "", HASH_GONE
	}
	// Gone, or running another program by now: look for the file where the
	// kernel side saw it.
	if digest == "" && exe_path != "" && problem != HASH_NOT_A_FILE && problem != HASH_TOO_LARGE {
		exe = strings.trim_suffix(exe_path, " (deleted)")
		digest, problem = hash_recorded_file(d, actor.tgid, exe_path, &actor.exe)
	}

	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, `{{"type":"actor","tgid":%d,"start_ns":%d,"comm":`, actor.tgid, actor.start_ns)
	write_json_string(&b, actor.comm[:])
	fmt.sbprintf(&b, `,"exe_dev":%d,"exe_ino":%d,"exe":`, actor.exe.dev, actor.exe.ino)
	write_json_string_or_null(&b, exe)
	strings.write_byte(&b, ',')
	write_json_digest(&b, digest, problem)

	// The kernel recorded the parent, so the chain can be followed even if
	// the actor itself is gone.
	strings.write_string(&b, `,"ancestors":[`)
	pid := actor.ppid
	for depth := 0; depth < MAX_ANCESTORS && pid > 1; depth += 1 {
		if depth > 0 {
			strings.write_byte(&b, ',')
		}
		ancestor_exe, ancestor_digest, ancestor_problem := inspect_executable(d, pid)
		fmt.sbprintf(&b, `{{"tgid":%d,"exe":`, pid)
		write_json_string_or_null(&b, ancestor_exe)
		strings.write_byte(&b, ',')
		write_json_digest(&b, ancestor_digest, ancestor_problem)
		strings.write_byte(&b, '}')

		parent, _, ok := read_stat(pid)
		if !ok {
			break
		}
		pid = parent
	}
	strings.write_string(&b, "]}")
	// Not tied to the session that was reached into: the same process may
	// turn to another game next, and is only described once.
	emit(d, 0, strings.to_string(b))
}

// The program a process is running and its hash. /proc/<pid>/exe leads to
// the file itself, even if it has been renamed or deleted since it started.
// With `expected`, a program that is not that file is not hashed.
inspect_executable :: proc(d: ^Daemon, pid: u32, expected: ^File_Identity = nil) -> (exe: string, digest: string, problem: string) {
	link := fmt.ctprintf("/proc/%d/exe", pid)
	exe = strings.trim_suffix(read_link(link), " (deleted)")
	if exe == "" {
		return "", "", HASH_GONE
	}
	digest, problem = hash_file(d, link, expected)
	return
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
