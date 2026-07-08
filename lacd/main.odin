// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lacd loads the kernel side of lac, lets games register over a unix socket
// and prints every record as one JSON object per line on stdout.

import "base:intrinsics"
import "core:c"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/linux"
import "core:sys/posix"
import "core:time"

BPF_OBJECT := #load("../build/lac.bpf.o")

// Also LAC_DEFAULT_SOCKET in client/lac_client.h.
DEFAULT_SOCKET :: "/run/lac/lacd.sock"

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
	started:      time.Tick,
	tasks_fd:     c.int,
	vma_iterator: ^Bpf_Program,
	ring:         ^Ring_Buffer,
	epoll:        linux.Fd,
	listener:     linux.Fd,
	clients:      [MAX_CLIENTS]linux.Fd,
	next_evicted: int,
	next_session: u64,
	// Processes of registered games, by thread-group id.
	processes:    map[u32]^Process,
	// Actors already reported.
	actors:       map[Actor_Id]struct{},
	digests:      map[File_Version]string,
	hash_buffer:  []u8,
	// Kinds of performance event by the number the kernel gave them.
	pmus:         map[u32]string,
	// The taint flags and lockdown mode last printed, and when to look again.
	kernel_state:    string,
	state_check_due: i64, // in now_ns() time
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
	d.started = time.tick_now()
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

	d.tasks_fd = find_map(obj, "protected_tasks")
	d.vma_iterator = bpf_object__find_program_by_name(obj, "lac_dump_exec_vmas")
	if d.vma_iterator == nil {
		die_errno("find program lac_dump_exec_vmas")
	}
	d.ring = ring_buffer__new(find_map(obj, "events"), handle_event, &d, nil)
	if d.ring == nil {
		die_errno("open ring buffer")
	}

	// Looking at a game's mappings and at an actor's executable goes through
	// the same kernel checks that lac reports. Tell the kernel side who lacd
	// is before anything is attached.
	config_key: u32 = 0
	// 0 on a kernel without user-space probes; no kind of event that could
	// be mistaken for them has that number.
	uprobe_type, _ := read_pmu_type("uprobe")
	config := Config {
		lacd_tgid   = u32(linux.getpid()),
		uprobe_type = uprobe_type,
	}
	if rc := bpf_map_update_elem(find_map(obj, "lac_config"), &config_key, &config, BPF_ANY); rc < 0 {
		die_code("write config", rc)
	}

	// The links stay open until the process exits; the kernel detaches then.
	// The iterator is attached per use, in snapshot().
	programs := 0
	for prog := bpf_object__next_program(obj, nil); prog != nil; prog = bpf_object__next_program(obj, prog) {
		if prog == d.vma_iterator {
			continue
		}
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

	// The platform record states the taint flags and lockdown mode as they
	// are now; later changes are printed as kernel_state records.
	print_platform()
	d.kernel_state = strings.clone(kernel_state())
	d.state_check_due = now_ns(&d) + KERNEL_STATE_INTERVAL
	{
		b := strings.builder_make(context.temp_allocator)
		fmt.sbprintf(&b, `{{"type":"ready","programs":%d,"socket":`, programs)
		write_json_string(&b, transmute([]u8)socket_path)
		strings.write_byte(&b, '}')
		fmt.println(strings.to_string(b))
	}

	ready: [16]linux.EPoll_Event
	for {
		count, wait_errno := linux.epoll_wait(d.epoll, raw_data(ready[:]), len(ready), next_timeout(&d))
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
		run_due_snapshots(&d)
		if now_ns(&d) >= d.state_check_due {
			check_kernel_state(&d)
		}
		free_all(context.temp_allocator)
	}
}

// Milliseconds until lacd next has something to do without being woken.
next_timeout :: proc(d: ^Daemon) -> i32 {
	wait := max(d.state_check_due - now_ns(d), 0)
	timeout := i32((wait + MILLISECOND - 1) / MILLISECOND)
	if snapshot := next_snapshot_timeout(d); snapshot >= 0 {
		timeout = min(timeout, snapshot)
	}
	return timeout
}

// Nanoseconds since lacd started, on a clock that never goes backwards.
now_ns :: proc(d: ^Daemon) -> i64 {
	return i64(time.tick_since(d.started))
}

find_map :: proc(obj: ^Bpf_Object, name: cstring) -> c.int {
	fd := bpf_object__find_map_fd_by_name(obj, name)
	if fd < 0 {
		die_code(fmt.tprintf("find map %s", name), fd)
	}
	return fd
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
		// Report what the game had mapped before it registered, which is
		// where a library preloaded into it shows up.
		schedule_snapshot(d, track_process(d, u32(cred.pid), record.session), false)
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
