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

import "../evidence"
import "crosscheck"

BPF_OBJECT := #load("../build/lac.bpf.o")

// Also LAC_DEFAULT_SOCKET in client/lac_client.h.
DEFAULT_SOCKET :: "/run/lac/lacd.sock"

// From include/uapi/asm-generic/socket.h. SO_PEERPIDFD needs Linux 6.5.
SOL_SOCKET :: 1
SO_PEERCRED :: 17
SO_PEERPIDFD :: 77

// From include/uapi/linux/pidfd.h and nsfs.h.
PIDFD_GET_USER_NAMESPACE :: 0xFF09
NS_GET_PARENT :: 0xB702
NS_GET_OWNER_UID :: 0xB704
// User namespaces nest at most 32 deep.
MAX_USER_NAMESPACE_DEPTH :: 32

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
TAG_HASHES :: 2
TAG_TPM :: 3
TAG_CLIENT :: 4

Daemon :: struct {
	started:      time.Tick,
	tasks_fd:     c.int,
	vma_iterator: ^Bpf_Program,
	ring:         ^Ring_Buffer,
	epoll:        linux.Fd,
	listener:     linux.Fd,
	clients:      [MAX_CLIENTS]linux.Fd,
	// Clients whose request is with a worker; they are not given way.
	waiting:      [MAX_CLIENTS]bool,
	next_evicted: int,
	next_session: u64,
	// Processes of registered games, by thread-group id.
	processes:    map[u32]^Process,
	// Last given out to a Process; see settle_mapping.
	process_serial: u64,
	// Actors already reported, and to which session.
	actors:       map[Described_Actor]struct{},
	// Digests of files as they were, and what waits for one; see hashing.odin.
	digests:       map[File_Version]string,
	hashing:       map[Hash_Key][dynamic]Digest_Waiter,
	hashes_queued: int,
	hash_worker:   Worker(Hash_Job, Hash_Result),
	hasher:        Hasher,
	// Kinds of performance event by the number the kernel gave them.
	pmus:         map[u32]string,
	// The taint flags and lockdown mode last printed, and when to look again.
	kernel_state:    string,
	state_check_due: i64, // in now_ns() time

	// lacd's own user namespace; see session_user.
	user_namespace: Namespace_Id,

	// The signed logs games fetch, and the TPM that vouches for the key.
	reports:   Reports,
	tpm:       Tpm,
	event_log: Event_Log,
	// Sent apart from attestations; nil until the TPM worker read them.
	certificates: ^Certificates,

	// For lacd's checks on itself; see selfcheck.odin.
	attached:           [dynamic]Attached,
	counters_fd:        c.int,
	canary_page:        rawptr,
	heartbeat_interval: i64,
	heartbeat_due:      i64, // in now_ns() time
	// When to compare the lists again ahead of the heartbeat, or 0.
	recheck_due:        i64, // in now_ns() time
	heartbeats:         u64,
	last_seq:           u64,
	seen_events:        bool,

	// For comparing the kernel's lists with each other; see consistency.odin.
	task_iterator:     ^Bpf_Program,
	prog_iterator:     ^Bpf_Program,
	module_iterator:   ^Bpf_Program,
	perf_iterator:     ^Bpf_Program,
	own_programs:      map[u32]struct{},
	// lac's own maps, programs and links, as the kernel side has them in
	// own_objects, with their names; see add_own_object.
	own_objects_fd:    c.int,
	own_names:         map[Own_Object]cstring,
	// Modules seen being loaded, or loaded at startup, and not removed since.
	loaded_modules:    map[string]struct{},
	// existing_module records not printed yet, and how many there are.
	modules_unprinted: int,
	modules_listed:    int,
	// What the last comparison found, to see whether it lasts.
	unlisted_tasks:    [dynamic]crosscheck.Task,
	unknown_tasks:     [dynamic]crosscheck.Task,
	module_mismatches: [dynamic]crosscheck.Module_Mismatch,
	// Mismatch records already printed, and how many there were.
	reported:          map[string]struct{},
	mismatches:        u64,
}

main :: proc() {
	socket_path := DEFAULT_SOCKET
	heartbeat_seconds: i64 = DEFAULT_HEARTBEAT_SECONDS
	serve_ima := false

	args := os.args[1:]
	for i := 0; i < len(args); i += 1 {
		switch args[i] {
		case "--platform":
			fmt.println(platform_record())
			return
		case "--socket":
			i += 1
			if i >= len(args) {
				usage()
			}
			socket_path = args[i]
		case "--ima-log":
			// The machine's owner allows games to have IMA's log; see
			// eventlog.odin.
			serve_ima = true
		case "--heartbeat":
			i += 1
			if i >= len(args) {
				usage()
			}
			ok: bool
			if heartbeat_seconds, ok = parse_heartbeat(args[i]); !ok {
				usage()
			}
		case:
			usage()
		}
	}

	d: Daemon
	d.started = time.tick_now()
	d.next_session = LACD_SESSION + 1
	reports_init(&d)
	{
		ns, errno := linux.open("/proc/self/ns/user", {.CLOEXEC})
		if errno != .NONE {
			die_linux("open lacd's own user namespace", errno)
		}
		ok: bool
		d.user_namespace, ok = namespace_id(ns)
		linux.close(ns)
		if !ok {
			die("look at lacd's own user namespace")
		}
	}
	d.heartbeat_interval = heartbeat_seconds * 1000 * MILLISECOND
	for &fd in d.clients {
		fd = -1
	}

	// Without the BPF LSM the hooks cannot be attached. Say how to fix
	// that, rather than fail at the first hook.
	if lsms, err := os.read_entire_file("/sys/kernel/security/lsm", context.temp_allocator); err == nil {
		active := false
		for lsm in strings.split(strings.trim_space(string(lsms)), ",", context.temp_allocator) {
			active ||= lsm == "bpf"
		}
		if !active {
			die("the BPF LSM is not active: add bpf to lsm= on the kernel command line (see docs/installing.md)")
		}
	}

	opts := Bpf_Object_Open_Opts {
		sz          = size_of(Bpf_Object_Open_Opts),
		object_name = "lac",
	}
	obj := bpf_object__open_mem(raw_data(BPF_OBJECT), c.size_t(len(BPF_OBJECT)), &opts)
	if obj == nil {
		die_errno("open BPF object")
	}
	// Placing a user-space probe is seen in a kernel function that a kernel
	// built without uprobes does not have. Such a kernel has no probes to
	// report, so the program is left out there.
	uprobe_register := find_program(obj, "lac_uprobe_register")
	if libbpf_find_vmlinux_btf_id("uprobe_register", BPF_TRACE_FENTRY) < 0 {
		bpf_program__set_autoload(uprobe_register, false)
	}
	// Mapping one of lac's maps is seen where the kernel maps it, a function
	// of its own that a kernel could do without. Where there is none, such
	// a mapping is not reported (see docs/known-limits.md).
	if libbpf_find_vmlinux_btf_id("bpf_map_mmap", BPF_TRACE_FEXIT) < 0 {
		bpf_program__set_autoload(find_program(obj, "lac_bpf_map_mmap"), false)
	}
	if rc := bpf_object__load(obj); rc < 0 {
		die_code("load BPF object", rc)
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

	// From the time the hooks below are attached, a process other than lacd
	// that asks for one of these maps or programs, or for one of the links
	// made for them, is reported. Until then nothing is: that is as short
	// as lacd can make it, which is why this comes before anything else.
	d.own_objects_fd = find_map(obj, "own_objects")
	for m := bpf_object__next_map(obj, nil); m != nil; m = bpf_object__next_map(obj, m) {
		add_own_object(&d, .Map, map_id(m), bpf_map__name(m))
	}
	for prog := bpf_object__next_program(obj, nil); prog != nil; prog = bpf_object__next_program(obj, prog) {
		if bpf_program__autoload(prog) {
			id := program_id(prog)
			d.own_programs[id] = {}
			add_own_object(&d, .Prog, id, bpf_program__name(prog))
		}
	}

	d.tasks_fd = find_map(obj, "protected_tasks")
	d.counters_fd = find_map(obj, "counters")
	d.vma_iterator = find_program(obj, "lac_dump_exec_vmas")
	d.task_iterator = find_program(obj, "lac_dump_tasks")
	d.prog_iterator = find_program(obj, "lac_dump_bpf_progs")
	d.module_iterator = find_program(obj, "lac_dump_modules")
	d.perf_iterator = find_program(obj, "lac_dump_perf_events")

	// The links stay open until the process exits; the kernel detaches then.
	// The iterators are attached per use. The hooks that see lac's own
	// objects being used go first, for the reason above.
	for name in ([]cstring{"lac_bpf_map", "lac_bpf_prog", "lac_bpf", "lac_capable", "lac_inode_create", "lac_mmap_file", "lac_bpf_map_mmap"}) {
		attach_program(&d, find_program(obj, name))
	}
	for prog := bpf_object__next_program(obj, nil); prog != nil; prog = bpf_object__next_program(obj, prog) {
		if prog == d.vma_iterator || prog == d.task_iterator || prog == d.prog_iterator || prog == d.module_iterator ||
		   prog == d.perf_iterator {
			continue
		}
		attach_program(&d, prog)
	}

	d.ring = ring_buffer__new(find_map(obj, "events"), handle_event, &d, nil)
	if d.ring == nil {
		die_errno("open ring buffer")
	}
	programs := len(d.attached)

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
	d.hash_worker.run = run_hash_job
	d.hash_worker.state = &d.hasher
	worker_start(&d, &d.hash_worker, "lacd-hash", TAG_HASHES)
	d.event_log = read_event_log(serve_ima)
	tpm_start(&d, serve_ima)

	// The platform record states the taint flags and lockdown mode as they
	// are now; later changes are printed as kernel_state records.
	emit(&d, 0, platform_record(), .Pinned)
	// The key is in lacd's memory, not the TPM's: each attestation vouches
	// for the log up to where it was asked instead (see tpm.odin).
	emit(&d, 0, fmt.tprintf(`{{"type":"key","alg":"ed25519","key":"%s","in_tpm":false}}`, evidence.to_hex(d.reports.public_key[:])), .Pinned)
	d.kernel_state = strings.clone(kernel_state())
	d.state_check_due = now_ns(&d) + KERNEL_STATE_INTERVAL
	print_existing_bpf_progs(&d)
	print_existing_modules(&d)
	{
		b := strings.builder_make(context.temp_allocator)
		fmt.sbprintf(&b, `{{"type":"ready","programs":%d,"socket":`, programs)
		write_json_string(&b, transmute([]u8)socket_path)
		strings.write_byte(&b, '}')
		emit(&d, 0, strings.to_string(b), .Passing)
	}
	register_self(&d)

	// A page of its own for lacd to change the protection of; see
	// set_off_hooks.
	if page, map_errno := linux.mmap(0, PAGE_SIZE, {}, {.PRIVATE, .ANONYMOUS}); map_errno == .NONE {
		d.canary_page = page
	}
	heartbeat(&d)
	notify_ready()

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
			case TAG_HASHES:
				take_hash_results(&d)
			case TAG_TPM:
				take_tpm_replies(&d)
			case:
				serve_client(&d, int(tag - TAG_CLIENT))
			}
		}
		run_due_snapshots(&d)
		if now_ns(&d) >= d.state_check_due {
			check_kernel_state(&d)
		}
		if now_ns(&d) >= d.heartbeat_due {
			heartbeat(&d)
		} else if d.recheck_due != 0 && now_ns(&d) >= d.recheck_due {
			compare_lists(&d)
		}
		free_all(context.temp_allocator)
	}
}

// Milliseconds until lacd next has something to do without being woken.
next_timeout :: proc(d: ^Daemon) -> i32 {
	due := min(d.state_check_due, d.heartbeat_due)
	if d.recheck_due != 0 {
		due = min(due, d.recheck_due)
	}
	wait := max(due - now_ns(d), 0)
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

find_program :: proc(obj: ^Bpf_Object, name: cstring) -> ^Bpf_Program {
	prog := bpf_object__find_program_by_name(obj, name)
	if prog == nil {
		die_errno(fmt.tprintf("find program %s", name))
	}
	return prog
}

// Attaches one of the kernel side's programs, unless it was left out or is
// attached already, and keeps the link.
attach_program :: proc(d: ^Daemon, prog: ^Bpf_Program) {
	if !bpf_program__autoload(prog) {
		return
	}
	for attached in d.attached {
		if attached.name == bpf_program__name(prog) {
			return
		}
	}
	link := bpf_program__attach(prog)
	if link == nil {
		die_errno(fmt.tprintf("attach %s", bpf_program__name(prog)))
	}
	remember_link(d, prog, link)
}

// Makes lacd itself the first session, so that a process reaching into lacd
// is reported the same way as one reaching into a game.
register_self :: proc(d: ^Daemon) {
	pid := linux.getpid()
	pidfd, errno := linux.pidfd_open(pid, {})
	if errno != .NONE {
		die_linux("open a handle on lacd itself", errno)
	}
	defer linux.close(linux.Fd(pidfd))

	key := c.int(pidfd)
	record := Task_Record {
		session = LACD_SESSION,
	}
	if rc := bpf_map_update_elem(d.tasks_fd, &key, &record, BPF_NOEXIST); rc < 0 {
		die_code("register lacd itself", rc)
	}
	emitf(d, 0, `{{"type":"session","session":%d,"tgid":%d,"uid":%d,"role":"lacd"}}`, LACD_SESSION, pid, linux.getuid())
	schedule_snapshot(d, track_process(d, u32(pid), LACD_SESSION), false)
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
	// Any local process may register itself, so the socket is read-write
	// for everyone. bind gives it that mode as it creates it, less the
	// umask; changing the mode afterwards would go by the path, which
	// someone who can write to the directory could by then have made a
	// link to another file. The umask belongs to the whole process, but no
	// other thread has started yet.
	old_mask := linux.umask({.IXUSR, .IXGRP, .IXOTH})
	errno = linux.bind(fd, &addr)
	linux.umask(old_mask)
	if errno != .NONE {
		die_linux(fmt.tprintf("bind %s", path), errno)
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
		for tries := 0; slot < 0 && tries < MAX_CLIENTS; tries += 1 {
			candidate := d.next_evicted
			d.next_evicted = (candidate + 1) % MAX_CLIENTS
			if !d.waiting[candidate] {
				slot = candidate
				linux.close(d.clients[slot])
			}
		}
		if slot < 0 {
			linux.close(fd)
			continue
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

	request_buf: [MAX_REQUEST]u8
	n, errno := linux.recv(fd, request_buf[:], {.DONTWAIT})
	if errno == .EAGAIN {
		// The slot was handed to a newer connection that has not sent yet.
		return
	}
	reply := ""
	if errno == .NONE && n > 0 {
		reply = answer(d, fd, slot, string(request_buf[:n]))
		if reply == "" {
			// A worker answers; until then the connection stays open, and
			// is not looked at.
			d.waiting[slot] = true
			linux.epoll_ctl(d.epoll, .DEL, fd, nil)
			return
		}
	}
	reply_to_client(d, slot, reply)
}

// Sends a reply, if there is one, and closes the connection.
reply_to_client :: proc(d: ^Daemon, slot: int, reply: string) {
	fd := d.clients[slot]
	if reply != "" {
		// A client that has already gone is nothing to remark on; any other
		// failure would otherwise look to the client like a connection
		// closed for no reason, and leave nothing in lacd's log.
		if _, errno := linux.send(fd, transmute([]u8)reply, {.DONTWAIT, .NOSIGNAL}); errno != .NONE && errno != .EPIPE && errno != .ECONNRESET {
			fmt.eprintfln("lacd: send a reply of %d bytes: %v", len(reply), errno)
		}
	}
	linux.close(fd)
	d.clients[slot] = -1
	d.waiting[slot] = false
}

// The longest request: "activate" and a challenge.
MAX_REQUEST :: 16 + 2 * MAX_CHALLENGE

// The reply to one request, or "" if a worker will give it. The kernel
// supplies a pidfd for the process at the other end of `sock`, so the caller
// is identified without trusting anything it says and without a pid race.
answer :: proc(d: ^Daemon, sock: linux.Fd, slot: int, request: string) -> string {
	verb, _, arguments := strings.partition(request, " ")
	if verb != "register" && verb != "report" && verb != "attest" && verb != "eventlog" && verb != "certificates" &&
	   verb != "activate" {
		return "error unknown request"
	}

	pidfd: c.int = -1
	if peer_option(sock, SO_PEERPIDFD, &pidfd) != .NONE {
		return "error cannot identify caller"
	}
	defer linux.close(linux.Fd(pidfd))

	if verb == "register" {
		return register_peer(d, sock, pidfd)
	}
	// The rest is for processes of a registered game, and answered from
	// that game's own log.
	record: Task_Record
	if bpf_map_lookup_elem(d.tasks_fd, &pidfd, &record) < 0 || record.session == LACD_SESSION {
		return "error not registered"
	}
	switch verb {
	case "report":
		return report_reply(d, record.session, arguments)
	case "eventlog":
		return event_log_reply(d, arguments)
	case "certificates":
		return certificates_reply(d, arguments)
	case "activate":
		return activation_reply(d, slot, arguments)
	}
	return attestation_reply(d, slot, record.session, arguments)
}

// Marks the process behind `pidfd` as protected.
register_peer :: proc(d: ^Daemon, sock: linux.Fd, pidfd: c.int) -> string {
	pidfd := pidfd
	cred: Peer_Cred
	if peer_option(sock, SO_PEERCRED, &cred) != .NONE {
		return "error cannot identify caller"
	}

	// Already registered, or started by a registered process?
	record: Task_Record
	if bpf_map_lookup_elem(d.tasks_fd, &pidfd, &record) == 0 {
		return fmt.tprintf("ok %d", record.session)
	}
	user, known := session_user(d, pidfd, cred.uid)
	if !known {
		return "error cannot identify caller"
	}
	// The log comes first, so that nothing about the session is missed.
	switch open_log(d, d.next_session, user) {
	case .None:
	case .Too_Many:
		return "error too many sessions"
	case .Too_Many_Of_User:
		return "error too many sessions for this user"
	}
	record.session = d.next_session
	if bpf_map_update_elem(d.tasks_fd, &pidfd, &record, BPF_NOEXIST) < 0 {
		close_log_if_over(d, record.session)
		return "error registration failed"
	}
	d.next_session += 1
	emitf(d, record.session, `{{"type":"session","session":%d,"tgid":%d,"uid":%d,"role":"game"}}`, record.session, cred.pid, cred.uid)
	// Report what the game had mapped before it registered, which is where
	// a library preloaded into it shows up.
	schedule_snapshot(d, track_process(d, u32(cred.pid), record.session), false)
	list_open_perf_events(d, record.session)
	return fmt.tprintf("ok %d", record.session)
}

Namespace_Id :: struct {
	dev: u64,
	ino: u64,
}

namespace_id :: proc(ns: linux.Fd) -> (id: Namespace_Id, ok: bool) {
	st: linux.Stat
	if linux.fstat(ns, &st) != .NONE {
		return {}, false
	}
	return {u64(st.dev), u64(st.ino)}, true
}

// The user a session of the process behind `pidfd`, whose uid is `uid`, is
// counted against. That is the user who owns the process's user namespace,
// as lacd sees it: `uid` itself in lacd's own namespace, and otherwise the
// owner of the namespace just below lacd's that the process's descends from.
// In a namespace of their own, as newuidmap makes, a user's processes can
// have any of the many uids the user was given, and each would otherwise be
// a user with sessions of its own. Not known, and the session refused, if
// the process has ended or lacd may not look at it: lacd must be able to
// look at a game's processes anyway, and to count it against anyone else
// could be used to get around the limit. The kernel hands over the
// process's namespace by the pidfd itself (since Linux 6.11, older than any
// lac supports), so there is no process id that could be another process's
// by then.
session_user :: proc(d: ^Daemon, pidfd: c.int, uid: u32) -> (user: u32, known: bool) {
	ret := int(linux.ioctl(linux.Fd(pidfd), PIDFD_GET_USER_NAMESPACE, 0))
	if ret < 0 {
		return 0, false
	}
	ns := linux.Fd(ret)
	defer linux.close(ns)
	id := namespace_id(ns) or_return
	if id == d.user_namespace {
		return uid, true
	}
	for _ in 0 ..< MAX_USER_NAMESPACE_DEPTH {
		// Refused for a namespace that is not below lacd's own.
		ret = int(linux.ioctl(ns, NS_GET_PARENT, 0))
		if ret < 0 {
			return 0, false
		}
		parent := linux.Fd(ret)
		parent_id, ok := namespace_id(parent)
		if !ok {
			linux.close(parent)
			return 0, false
		}
		if parent_id == d.user_namespace {
			linux.close(parent)
			if int(linux.ioctl(ns, NS_GET_OWNER_UID, uintptr(&user))) < 0 {
				return 0, false
			}
			return user, true
		}
		linux.close(ns)
		ns = parent
	}
	return 0, false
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
	fmt.eprintln("usage: lacd [--socket <path>] [--heartbeat <seconds>] [--ima-log]")
	fmt.eprintln("       lacd --platform")
	os.exit(2)
}

die :: proc(what: string) -> ! {
	fmt.eprintfln("lacd: %s", what)
	os.exit(1)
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
