// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The file a receiver's state is kept in (--state). A call holds an
// exclusive lock on it from reading it to replacing it, so that calls on
// the same file take turns, and replaces it whole: the new state is written
// to a file next to it and renamed over it. A state is only replaced when
// the input was valid.
//
// Neither file is opened through a symbolic link, and the new one is made
// afresh, so that what lac-verify writes goes into the directory the state
// is in and nowhere else. The rename is made durable before a verdict is
// printed: a state that came back after a crash would hand out as unused
// a nonce that a verdict was already given for.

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
		fd, errno := linux.open(name, {.RDWR, .CREAT, .NOFOLLOW, .CLOEXEC}, {.IRUSR, .IWUSR})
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
	// One left by a call that did not finish is no use, and while the
	// lock is held no other call is writing it.
	if errno := linux.unlink(name); errno != .NONE && errno != .ENOENT {
		fail_state(temporary, "cannot remove")
	}
	fd, errno := linux.open(name, {.WRONLY, .CREAT, .EXCL, .NOFOLLOW, .CLOEXEC}, {.IRUSR, .IWUSR})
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
	directory := "."
	if slash := strings.last_index_byte(locked.path, '/'); slash >= 0 {
		directory = locked.path[:slash + 1]
	}
	dir_fd, dir_errno := linux.open(strings.clone_to_cstring(directory), {.DIRECTORY, .CLOEXEC})
	if dir_errno != .NONE || linux.fsync(dir_fd) != .NONE {
		fail_state(directory, "cannot sync")
	}
	linux.close(dir_fd)
}

fail_state :: proc(path: string, problem: string) -> ! {
	fmt.eprintfln("lac-verify: state %s: %s", path, problem)
	os.exit(2)
}

// The receiver's clock, in seconds since 1970.
now :: proc() -> i64 {
	return time.time_to_unix(time.now())
}
