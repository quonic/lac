// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The file a receiver's state is kept in (--state). A call holds an
// exclusive lock on it from reading it to replacing it, so that calls on
// the same file take turns, and replaces it whole: the new state is written
// to a file next to it and renamed over it. A state is only replaced when
// the input was valid.

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/linux"
import "core:time"

import "../evidence"

Locked_State :: struct {
	path:  string,
	fd:    linux.Fd,
	state: evidence.State,
}

// Opens the state at `path`, a new one if there is no file, and locks it
// until the process exits.
lock_state :: proc(path: string) -> (locked: Locked_State) {
	locked.path = path
	name := strings.clone_to_cstring(path)
	for {
		fd, errno := linux.open(name, {.RDWR, .CREAT, .CLOEXEC}, {.IRUSR, .IWUSR})
		if errno != .NONE {
			fail_state(path, "cannot open")
		}
		if linux.flock(fd, {.EX}) != .NONE {
			fail_state(path, "cannot lock")
		}
		// Whoever held the lock before may have replaced the file while
		// this call waited for it; then the lock is on the old one.
		held, current: linux.Stat
		if linux.fstat(fd, &held) == .NONE && linux.stat(name, &current) == .NONE &&
		   held.dev == current.dev && held.ino == current.ino {
			locked.fd = fd
			break
		}
		linux.close(fd)
	}
	text, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		fail_state(path, "cannot read")
	}
	ok: bool
	if locked.state, ok = evidence.state_parse(string(text)); !ok {
		fail_state(path, "is not a lac-verify state")
	}
	return
}

// Replaces the state file with the state as it is now. The lock stays held.
save_state :: proc(locked: ^Locked_State) {
	text := evidence.state_format(locked.state)
	temporary := fmt.aprintf("%s.tmp", locked.path)
	name := strings.clone_to_cstring(temporary)
	fd, errno := linux.open(name, {.WRONLY, .CREAT, .TRUNC, .CLOEXEC}, {.IRUSR, .IWUSR})
	if errno != .NONE {
		fail_state(temporary, "cannot create")
	}
	data := transmute([]u8)text
	for len(data) > 0 {
		n, write_errno := linux.write(fd, data)
		if write_errno != .NONE || n <= 0 {
			fail_state(temporary, "cannot write")
		}
		data = data[n:]
	}
	if linux.fsync(fd) != .NONE || linux.close(fd) != .NONE {
		fail_state(temporary, "cannot write")
	}
	if linux.rename(name, strings.clone_to_cstring(locked.path)) != .NONE {
		fail_state(locked.path, "cannot replace")
	}
}

fail_state :: proc(path: string, problem: string) -> ! {
	fmt.eprintfln("lac-verify: state %s: %s", path, problem)
	os.exit(2)
}

// The receiver's clock, in seconds since 1970.
now :: proc() -> i64 {
	return time.time_to_unix(time.now())
}
