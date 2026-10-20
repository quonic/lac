// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// What lacd does for the service manager that started it, if one did.

import "base:intrinsics"
import "core:os"
import "core:sys/linux"

// Tells systemd that lacd is up: its hooks are attached and its socket is
// listening, so that what is ordered after lacd can count on both. systemd
// says where to send this in NOTIFY_SOCKET; without it nothing is sent.
notify_ready :: proc() {
	path := os.get_env("NOTIFY_SOCKET", context.temp_allocator)
	addr: linux.Sock_Addr_Un
	addr.sun_family = .UNIX
	if len(path) < 2 || len(path) >= len(addr.sun_path) {
		return
	}
	copy(addr.sun_path[:], path)
	// A name that starts with '@' is not a file; the kernel wants a zero
	// there.
	if path[0] == '@' {
		addr.sun_path[0] = 0
	} else if path[0] != '/' {
		return
	}

	fd, errno := linux.socket(.UNIX, .DGRAM, {.CLOEXEC}, linux.Protocol(0))
	if errno != .NONE {
		return
	}
	defer linux.close(fd)
	// The address is as long as the name, which is why this is not
	// linux.sendto: that passes the whole structure.
	message := "READY=1"
	MSG_NOSIGNAL :: 0x4000
	intrinsics.syscall(
		linux.SYS_sendto,
		uintptr(fd), uintptr(raw_data(message)), uintptr(len(message)), MSG_NOSIGNAL,
		uintptr(&addr), offset_of(linux.Sock_Addr_Un, sun_path) + uintptr(len(path)),
	)
}
