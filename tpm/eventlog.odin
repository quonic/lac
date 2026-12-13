// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

import "core:os"
import "core:strings"
import "core:sys/linux"

import "../evidence"

// Where the kernel shows the TPM event log the firmware handed it.
EVENT_LOG_PATH :: "/sys/kernel/security/tpm0/binary_bios_measurements"

// The event log, or nil if the machine has none or it is larger than
// evidence.MAX_EVENT_LOG.
read_event_log :: proc(allocator := context.allocator) -> []u8 {
	return read_until_end(EVENT_LOG_PATH, evidence.MAX_EVENT_LOG, allocator)
}

// The whole of a file the kernel makes up as it is read, or nil if it cannot
// be read, is empty or is larger than `limit`. Such files show a size of 0,
// so they are read until they end.
read_until_end :: proc(path: string, limit: int, allocator := context.allocator) -> []u8 {
	f, err := os.open(path)
	if err != nil {
		return nil
	}
	defer os.close(f)
	buffer := make([dynamic]u8, allocator)
	chunk: [16384]u8
	for {
		n, read_err := os.read(f, chunk[:])
		if n > 0 {
			append(&buffer, ..chunk[:n])
		}
		if read_err != nil || n == 0 || len(buffer) > limit {
			break
		}
	}
	if len(buffer) == 0 || len(buffer) > limit {
		delete(buffer)
		return nil
	}
	return buffer[:]
}

// Where the kernel shows the command line it was booted with.
KERNEL_CMDLINE_PATH :: "/proc/cmdline"

// The kernel command line, without the newline the kernel ends it with; nil
// if it cannot be read or is longer than evidence.MAX_CMDLINE, which an
// attestation has no room for.
read_kernel_cmdline :: proc(allocator := context.allocator) -> []u8 {
	data := read_until_end(KERNEL_CMDLINE_PATH, evidence.MAX_CMDLINE + 1, allocator)
	if len(data) > 0 && data[len(data) - 1] == '\n' {
		data = data[:len(data) - 1]
	}
	if len(data) > evidence.MAX_CMDLINE {
		delete(data, allocator)
		return nil
	}
	return data
}

// Where systemd logs what it measures after boot, and where the kernel's
// IMA lists the files it measured.
SYSTEMD_LOG_PATH :: "/run/log/systemd/tpm2-measure.log"
IMA_LOG_PATH :: "/sys/kernel/security/ima/binary_runtime_measurements"

// A log that only grows while the machine runs, as far as it has been read.
// It is kept open and read on from where it was left, so each update reads
// only what was added.
Growing_Log :: struct {
	path:      string,
	limit:     int,
	// systemd writes a record and extends the register under an exclusive
	// lock on its log, so read under a shared one: then what is read holds
	// every record whose register was extended before.
	lock:      bool,
	fd:        linux.Fd,
	opened:    bool,
	// What was read, unless the caller took it out (lacd does, to keep it
	// elsewhere), and how much was read in all.
	data:      [dynamic]u8,
	size:      int,
	// Grew larger than `limit`; it is then no longer read.
	too_large: bool,
}

make_growing_log :: proc(path: string, limit: int, lock := false, allocator := context.allocator) -> Growing_Log {
	return {path = path, limit = limit, lock = lock, data = make([dynamic]u8, allocator)}
}

// Reads what was added to the log since the last time. Opens it if it was
// not open yet, since systemd's log can appear after lacd starts.
update_growing_log :: proc(log: ^Growing_Log) {
	if log.too_large {
		return
	}
	if !log.opened {
		path := strings.clone_to_cstring(log.path, context.temp_allocator)
		fd, errno := linux.open(path, {.CLOEXEC})
		if errno != .NONE {
			return
		}
		log.fd = fd
		log.opened = true
	}
	if log.lock {
		linux.flock(log.fd, {.SH})
	}
	chunk: [65536]u8
	for {
		n, errno := linux.read(log.fd, chunk[:])
		if errno == .EINTR {
			continue
		}
		if errno != .NONE || n <= 0 {
			break
		}
		append(&log.data, ..chunk[:n])
		log.size += n
		if log.size > log.limit {
			log.too_large = true
			break
		}
	}
	if log.lock {
		linux.flock(log.fd, {.UN})
	}
	if log.too_large {
		linux.close(log.fd)
		log.opened = false
		clear(&log.data)
	}
}
