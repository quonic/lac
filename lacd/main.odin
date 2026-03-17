// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lacd loads the kernel side of lac, lets games register over a unix socket
// and prints every record as one JSON object per line on stdout.

import "base:intrinsics"
import "base:runtime"
import "core:c"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/linux"
import "core:sys/posix"

BPF_OBJECT := #load("../build/lac.bpf.o")

// Also LAC_DEFAULT_SOCKET in client/lac_client.h.
DEFAULT_SOCKET :: "/run/lac/lacd.sock"

// The structs below mirror bpf/lac_event.h; change both together.
COMM_LEN :: 16

Task_Record :: struct {
	session: u64,
}
#assert(size_of(Task_Record) == 8)

Event_Kind :: enum u32 {
	Access_Check = 1,
}

Event :: struct {
	ts_boot_ns:     u64,
	seq:            u64,
	target_session: u64,
	actor_session:  u64,
	kind:           Event_Kind,
	mode:           u32,
	actor_tgid:     u32,
	actor_pid:      u32,
	actor_uid:      u32,
	target_tgid:    u32,
	actor_comm:     [COMM_LEN]u8,
}
#assert(size_of(Event) == 72)

// From include/linux/ptrace.h.
PTRACE_MODE_ATTACH :: 0x02

EEXIST :: 17

// From include/uapi/asm-generic/socket.h. SO_PEERPIDFD needs Linux 6.5.
SOL_SOCKET :: 1
SO_PEERCRED :: 17
SO_PEERPIDFD :: 77

Peer_Cred :: struct {
	pid: i32,
	uid: u32,
	gid: u32,
}

// Connections that have not sent their request yet. Any local process can
// connect, so the number held open is bounded and the oldest gives way.
MAX_CLIENTS :: 64

// What an epoll entry refers to; client slots follow TAG_CLIENT.
TAG_RING :: 0
TAG_LISTENER :: 1
TAG_CLIENT :: 2

Daemon :: struct {
	tasks_fd:     c.int,
	ring:         ^Ring_Buffer,
	epoll:        linux.Fd,
	listener:     linux.Fd,
	clients:      [MAX_CLIENTS]linux.Fd,
	next_evicted: int,
	next_session: u64,
}

main :: proc() {
	socket_path := DEFAULT_SOCKET

	args := os.args[1:]
	for i := 0; i < len(args); i += 1 {
		switch args[i] {
		case "--platform":
			print_platform()
			return
		case "--socket":
			i += 1
			if i >= len(args) {
				usage()
			}
			socket_path = args[i]
		case:
			usage()
		}
	}

	d: Daemon
	d.next_session = 1
	for &fd in d.clients {
		fd = -1
	}

	opts := Bpf_Object_Open_Opts {
		sz          = size_of(Bpf_Object_Open_Opts),
		object_name = "lac",
	}
	obj := bpf_object__open_mem(raw_data(BPF_OBJECT), c.size_t(len(BPF_OBJECT)), &opts)
	if obj == nil {
		die_errno("open BPF object")
	}
	if rc := bpf_object__load(obj); rc < 0 {
		die_code("load BPF object", rc)
	}

	d.tasks_fd = bpf_object__find_map_fd_by_name(obj, "protected_tasks")
	if d.tasks_fd < 0 {
		die_code("find map protected_tasks", d.tasks_fd)
	}
	events_fd := bpf_object__find_map_fd_by_name(obj, "events")
	if events_fd < 0 {
		die_code("find map events", events_fd)
	}
	d.ring = ring_buffer__new(events_fd, handle_event, nil, nil)
	if d.ring == nil {
		die_errno("open ring buffer")
	}

	// The links stay open until the process exits; the kernel detaches then.
	programs := 0
	for prog := bpf_object__next_program(obj, nil); prog != nil; prog = bpf_object__next_program(obj, prog) {
		if bpf_program__attach(prog) == nil {
			die_errno(fmt.tprintf("attach %s", bpf_program__name(prog)))
		}
		programs += 1
	}

	// Listen only once the hooks are attached, so a game is never told it is
	// registered while nothing is watching.
	d.listener = open_listener(socket_path)

	errno: linux.Errno
	d.epoll, errno = linux.epoll_create1({.FDCLOEXEC})
	if errno != .NONE {
		die_linux("create epoll", errno)
	}
	watch(&d, linux.Fd(ring_buffer__epoll_fd(d.ring)), TAG_RING)
	watch(&d, d.listener, TAG_LISTENER)

	print_platform()
	fmt.printfln(`{{"type":"ready","programs":%d,"socket":"%s"}}`, programs, json_escape_temp(socket_path))

	ready: [16]linux.EPoll_Event
	for {
		count, wait_errno := linux.epoll_wait(d.epoll, raw_data(ready[:]), len(ready), -1)
		if wait_errno == .EINTR {
			continue
		}
		if wait_errno != .NONE {
			die_linux("wait for events", wait_errno)
		}
		for entry in ready[:count] {
			switch tag := entry.data.u64; tag {
			case TAG_RING:
				if rc := ring_buffer__consume(d.ring); rc < 0 {
					die_code("read ring buffer", rc)
				}
			case TAG_LISTENER:
				accept_clients(&d)
			case:
				serve_client(&d, int(tag - TAG_CLIENT))
			}
		}
		free_all(context.temp_allocator)
	}
}

open_listener :: proc(path: string) -> linux.Fd {
	addr: linux.Sock_Addr_Un
	addr.sun_family = .UNIX
	if len(path) >= len(addr.sun_path) {
		fmt.eprintfln("lacd: socket path too long: %s", path)
		os.exit(2)
	}
	copy(addr.sun_path[:], path)
	cpath := strings.clone_to_cstring(path, context.temp_allocator)

	// The directory may be missing after a reboot; a failure here shows up
	// as a failed bind.
	if slash := strings.last_index_byte(path, '/'); slash > 0 {
		dir := strings.clone_to_cstring(path[:slash], context.temp_allocator)
		linux.mkdir(dir, {.IRUSR, .IWUSR, .IXUSR, .IRGRP, .IXGRP, .IROTH, .IXOTH})
	}
	linux.unlink(cpath)

	fd, errno := linux.socket(.UNIX, .SEQPACKET, {.CLOEXEC, .NONBLOCK}, linux.Protocol(0))
	if errno != .NONE {
		die_linux("create socket", errno)
	}
	if errno = linux.bind(fd, &addr); errno != .NONE {
		die_linux(fmt.tprintf("bind %s", path), errno)
	}
	// Any local process may register itself.
	if errno = linux.chmod(cpath, {.IRUSR, .IWUSR, .IRGRP, .IWGRP, .IROTH, .IWOTH}); errno != .NONE {
		die_linux(fmt.tprintf("chmod %s", path), errno)
	}
	if errno = linux.listen(fd, 16); errno != .NONE {
		die_linux("listen", errno)
	}
	return fd
}

watch :: proc(d: ^Daemon, fd: linux.Fd, tag: u64) -> linux.Errno {
	entry := linux.EPoll_Event {
		events = {.IN},
		data = {u64 = tag},
	}
	return linux.epoll_ctl(d.epoll, .ADD, fd, &entry)
}

accept_clients :: proc(d: ^Daemon) {
	for {
		addr: linux.Sock_Addr_Un
		fd, errno := linux.accept(d.listener, &addr, {.CLOEXEC, .NONBLOCK})
		if errno != .NONE {
			return
		}

		slot := -1
		for existing, i in d.clients {
			if existing < 0 {
				slot = i
				break
			}
		}
		if slot < 0 {
			slot = d.next_evicted
			d.next_evicted = (slot + 1) % MAX_CLIENTS
			linux.close(d.clients[slot])
		}

		d.clients[slot] = fd
		if watch(d, fd, TAG_CLIENT + u64(slot)) != .NONE {
			linux.close(fd)
			d.clients[slot] = -1
		}
	}
}

// Reads the one request a client sends, answers it and closes the connection.
serve_client :: proc(d: ^Daemon, slot: int) {
	fd := d.clients[slot]
	if fd < 0 {
		return
	}

	request: [64]u8
	n, errno := linux.recv(fd, request[:], {.DONTWAIT})
	if errno == .EAGAIN {
		// The slot was handed to a newer connection that has not sent yet.
		return
	}
	if errno == .NONE && n > 0 {
		reply_buf: [64]u8
		reply := "error unknown request"
		if string(request[:n]) == "register" {
			reply = register_peer(d, fd, reply_buf[:])
		}
		linux.send(fd, transmute([]u8)reply, {.DONTWAIT, .NOSIGNAL})
	}
	linux.close(fd)
	d.clients[slot] = -1
}

// Marks the process at the other end of `sock` as protected and returns the
// reply to send. The kernel supplies a pidfd for the peer, so the process is
// identified without trusting anything it says and without a pid race.
register_peer :: proc(d: ^Daemon, sock: linux.Fd, reply: []u8) -> string {
	pidfd: c.int = -1
	if peer_option(sock, SO_PEERPIDFD, &pidfd) != .NONE {
		return "error cannot identify caller"
	}
	defer linux.close(linux.Fd(pidfd))

	cred: Peer_Cred
	peer_option(sock, SO_PEERCRED, &cred)

	record := Task_Record {
		session = d.next_session,
	}
	rc := bpf_map_update_elem(d.tasks_fd, &pidfd, &record, BPF_NOEXIST)
	switch {
	case rc == -EEXIST:
		// Already registered, or started by a registered process.
		if bpf_map_lookup_elem(d.tasks_fd, &pidfd, &record) < 0 {
			return "error registration failed"
		}
	case rc < 0:
		return "error registration failed"
	case:
		d.next_session += 1
		fmt.printfln(`{{"type":"session","session":%d,"tgid":%d,"uid":%d}}`, record.session, cred.pid, cred.uid)
	}
	return fmt.bprintf(reply, "ok %d", record.session)
}

peer_option :: proc(sock: linux.Fd, option: int, value: ^$T) -> linux.Errno {
	size: u32 = size_of(T)
	ret := int(intrinsics.syscall(
		linux.SYS_getsockopt,
		uintptr(sock), uintptr(SOL_SOCKET), uintptr(option), uintptr(value), uintptr(&size),
	))
	if ret < 0 {
		return linux.Errno(-ret)
	}
	return .NONE if size == size_of(T) else .EINVAL
}

handle_event :: proc "c" (ctx: rawptr, data: rawptr, size: c.size_t) -> c.int {
	context = runtime.default_context()

	if size < size_of(Event) {
		return 0
	}
	ev := (^Event)(data)

	kind := "unknown"
	switch ev.kind {
	case .Access_Check:
		kind = "access_check"
	}
	access := "attach" if ev.mode & PTRACE_MODE_ATTACH != 0 else "read"

	// Worst case every byte of the name becomes a six-byte \u00XX escape.
	comm_buf: [COMM_LEN * 6]u8
	comm := json_escape(comm_buf[:], ev.actor_comm[:])

	fmt.printfln(
		`{{"type":"event","seq":%d,"ts_boot_ns":%d,"kind":"%s","access":"%s","mode":%d,` +
		`"session":%d,"target_tgid":%d,` +
		`"actor_session":%d,"actor_tgid":%d,"actor_pid":%d,"actor_uid":%d,"actor_comm":"%s"}}`,
		ev.seq, ev.ts_boot_ns, kind, access, ev.mode,
		ev.target_session, ev.target_tgid,
		ev.actor_session, ev.actor_tgid, ev.actor_pid, ev.actor_uid, comm,
	)
	return 0
}

// Escapes bytes that did not come from lacd itself, such as a process name,
// which a process chooses freely: anything outside printable ASCII becomes
// \u00XX. Stops at the first NUL. `backing` needs six bytes per input byte.
json_escape :: proc(backing: []u8, text: []u8) -> string {
	hex := "0123456789abcdef"

	b := strings.builder_from_bytes(backing)
	for ch in text {
		if ch == 0 {
			break
		}
		if ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\' {
			strings.write_string(&b, "\\u00")
			strings.write_byte(&b, hex[ch >> 4])
			strings.write_byte(&b, hex[ch & 0xf])
		} else {
			strings.write_byte(&b, ch)
		}
	}
	return strings.to_string(b)
}

json_escape_temp :: proc(text: string) -> string {
	backing := make([]u8, len(text) * 6, context.temp_allocator)
	return json_escape(backing, transmute([]u8)text)
}

usage :: proc() -> ! {
	fmt.eprintln("usage: lacd [--socket <path>]")
	fmt.eprintln("       lacd --platform")
	os.exit(2)
}

die_errno :: proc(what: string) -> ! {
	fmt.eprintfln("lacd: %s: %s", what, posix.strerror(posix.errno()))
	os.exit(1)
}

die_code :: proc(what: string, rc: c.int) -> ! {
	fmt.eprintfln("lacd: %s: %s", what, posix.strerror(posix.Errno(-rc)))
	os.exit(1)
}

die_linux :: proc(what: string, errno: linux.Errno) -> ! {
	fmt.eprintfln("lacd: %s: %v", what, errno)
	os.exit(1)
}
