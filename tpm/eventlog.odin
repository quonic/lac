// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

import "core:os"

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
// if it cannot be read.
read_kernel_cmdline :: proc(allocator := context.allocator) -> []u8 {
	data := read_until_end(KERNEL_CMDLINE_PATH, 1 << 16, allocator)
	if len(data) > 0 && data[len(data) - 1] == '\n' {
		return data[:len(data) - 1]
	}
	return data
}
