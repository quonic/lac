// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:strings"
import "core:sys/linux"

// Identifies one state of one file. A digest is reused for as long as these
// all stay the same.
File_Version :: struct {
	dev_major:  u32,
	dev_minor:  u32,
	ino:        u64,
	size:       u64,
	mtime_sec:  i64,
	mtime_nsec: u32,
	ctime_sec:  i64,
	ctime_nsec: u32,
}

MAX_CACHED_DIGESTS :: 8192
HASH_BUFFER_SIZE :: 1 << 20

// Hashing happens on lacd's only thread, so a larger file would hold up
// everything else for too long.
MAX_HASHED_SIZE :: 4 << 30

// Why a file has no digest.
HASH_GONE :: "gone" // the process or the file was no longer there
HASH_UNREADABLE :: "unreadable"
HASH_NOT_A_FILE :: "not a regular file"
HASH_TOO_LARGE :: "too large"
HASH_MEMORY_BACKED :: "memory-backed" // lacd does not read memory, so it does not read these
HASH_CHANGED :: "changed" // not, or no longer, the file that was used
HASH_PATH_TOO_LONG :: "path-too-long" // the kernel side could not write down the path

// Returns the SHA-256 of the file `path` leads to, in hex, or the reason
// there is none. Callers pass /proc links that the kernel resolves to the
// exact file a process is using, so a renamed, replaced or deleted file
// cannot be swapped for another one.
//
// Where there is no such link, the caller passes what the kernel side saw of
// the file as `expected`, and a file that does not match it is not hashed.
hash_file :: proc(d: ^Daemon, path: cstring, expected: ^File_Identity = nil) -> (digest: string, problem: string) {
	// What the link leads to is chosen by the process being looked at, and
	// merely opening a device can have effects. So take a handle that opens
	// nothing, check that it is an ordinary file, and only then open that
	// same file for reading.
	handle, errno := linux.open(path, {.PATH, .CLOEXEC})
	if errno != .NONE {
		return "", HASH_GONE if errno == .ENOENT || errno == .ESRCH else HASH_UNREADABLE
	}
	defer linux.close(handle)

	st: linux.Statx
	if linux.statx(handle, "", {.EMPTY_PATH}, {.TYPE, .INO, .SIZE, .MTIME, .CTIME}, &st) != .NONE {
		return "", HASH_UNREADABLE
	}
	if !linux.S_ISREG(st.mode) {
		return "", HASH_NOT_A_FILE
	}
	// The device is not compared: what the kernel side reads from the
	// superblock is not always what stat reports, on btrfs for one.
	if expected != nil {
		if u64(st.ino) != expected.ino || st.size != expected.size ||
		   st.ctime.sec != expected.ctime_sec || st.ctime.nsec != expected.ctime_nsec {
			return "", HASH_CHANGED
		}
	}
	if st.size > MAX_HASHED_SIZE {
		return "", HASH_TOO_LARGE
	}

	version := File_Version {
		dev_major  = st.dev_major,
		dev_minor  = st.dev_minor,
		ino        = u64(st.ino),
		size       = st.size,
		mtime_sec  = st.mtime.sec,
		mtime_nsec = st.mtime.nsec,
		ctime_sec  = st.ctime.sec,
		ctime_nsec = st.ctime.nsec,
	}
	if cached, ok := d.digests[version]; ok {
		return cached, ""
	}

	fd: linux.Fd
	fd, errno = linux.open(fmt.ctprintf("/proc/self/fd/%d", handle), {.CLOEXEC})
	if errno != .NONE {
		return "", HASH_UNREADABLE
	}
	defer linux.close(fd)

	if d.hash_buffer == nil {
		d.hash_buffer = make([]u8, HASH_BUFFER_SIZE)
	}
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	sum: [32]u8
	// The file can grow while it is read; stop at the limit regardless.
	total: u64
	for {
		n, read_errno := linux.read(fd, d.hash_buffer)
		if read_errno == .EINTR {
			continue
		}
		total += u64(max(n, 0))
		if read_errno != .NONE || total > MAX_HASHED_SIZE {
			hash.final(&ctx, sum[:])
			return "", HASH_UNREADABLE if read_errno != .NONE else HASH_TOO_LARGE
		}
		if n == 0 {
			break
		}
		hash.update(&ctx, d.hash_buffer[:n])
	}
	hash.final(&ctx, sum[:])

	// A file that was written to while it was read has no meaningful digest.
	after: linux.Statx
	if linux.statx(fd, "", {.EMPTY_PATH}, {.SIZE, .CTIME}, &after) != .NONE {
		return "", HASH_UNREADABLE
	}
	if after.size != st.size || after.ctime.sec != st.ctime.sec || after.ctime.nsec != st.ctime.nsec {
		return "", HASH_CHANGED
	}

	if len(d.digests) >= MAX_CACHED_DIGESTS {
		for _, old in d.digests {
			delete(old)
		}
		clear(&d.digests)
	}
	digest = string(hex.encode(sum[:]))
	d.digests[version] = digest
	return digest, ""
}

// Hashes the file a process `tgid` used, from the path the kernel side
// recorded as that process saw it, and only if it is still the file
// `expected` describes. The process is tried first, which matters if it runs
// in a container; if it is gone, the path is tried as lacd sees it.
hash_recorded_file :: proc(d: ^Daemon, tgid: u32, path: string, expected: ^File_Identity) -> (digest: string, problem: string) {
	if path == "" {
		return "", HASH_UNREADABLE
	}
	// The kernel marks the path of a file that no longer has a name.
	if strings.has_suffix(path, " (deleted)") {
		return "", HASH_GONE
	}
	digest, problem = hash_file(d, fmt.ctprintf("/proc/%d/root%s", tgid, path), expected)
	if digest == "" && problem != HASH_NOT_A_FILE && problem != HASH_TOO_LARGE {
		digest, problem = hash_file(d, fmt.ctprintf("%s", path), expected)
	}
	return
}
