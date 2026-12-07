// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

import "core:os"

import "../evidence"

// Where the kernel shows the TPM event log the firmware handed it.
EVENT_LOG_PATH :: "/sys/kernel/security/tpm0/binary_bios_measurements"

// The event log, or nil if the machine has none or it is larger than
// evidence.MAX_EVENT_LOG. The file shows a size of 0, so it is read until
// it ends.
read_event_log :: proc(allocator := context.allocator) -> []u8 {
	f, err := os.open(EVENT_LOG_PATH)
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
		if read_err != nil || n == 0 || len(buffer) > evidence.MAX_EVENT_LOG {
			break
		}
	}
	if len(buffer) == 0 || len(buffer) > evidence.MAX_EVENT_LOG {
		delete(buffer)
		return nil
	}
	return buffer[:]
}
