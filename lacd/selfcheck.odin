// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lacd checking on itself. At a fixed interval it prints a heartbeat record,
// so that a receiver can tell a quiet machine from a lacd that has stopped,
// and before each one it checks that its kernel side is still in place:
//
//   - that each hook is still attached to the program lacd loaded, and
//   - for the hooks lacd can safely set off itself, that doing so still
//     reaches the program.
//
// None of this is proof against someone who controls the kernel; it catches
// lacd being interfered with by less than that, and plain breakage.
//
// lacd also lists its own maps, programs and links for the kernel side,
// which then reports any other process that gets or uses one of them: what
// root needs to do to change the kernel side's state without loading code
// of its own.

import "base:intrinsics"
import "core:fmt"
import "core:strings"
import "core:sys/linux"

DEFAULT_HEARTBEAT_SECONDS :: 10

// A hook program and the link that attaches it.
Attached :: struct {
	name:    cstring,
	link:    ^Bpf_Link,
	link_id: u32,
	prog_id: u32,
}

// The hooks lacd sets off itself, and the counter the kernel side keeps of
// lacd's own calls to each.
Canary :: struct {
	counter: Counter,
	hook:    string,
}

CANARIES :: [?]Canary {
	{.Ptrace_Access_Check, "ptrace_access_check"},
	{.Mmap_File, "mmap_file"},
	{.File_Mprotect, "file_mprotect"},
	{.Perf_Event_Alloc, "perf_event_alloc"},
	{.Bpf_Prog_Load, "bpf_prog_load"},
}

// Programs on kernel functions that a kernel can be built without. Where
// the function is missing, lacd leaves its program out, and every heartbeat
// names it in `links_left_out` (see docs/records.md).
Optional_Program :: struct {
	program:  cstring,
	function: cstring,
	attach:   i32,
}

OPTIONAL_PROGRAMS :: [?]Optional_Program {
	// Placing a user-space probe; a kernel without uprobes has none to report.
	{"lac_uprobe_register", "uprobe_register", BPF_TRACE_FENTRY},
	// Mapping one of lac's maps. Without it, such a mapping is not reported.
	{"lac_bpf_map_mmap", "bpf_map_mmap", BPF_TRACE_FEXIT},
	// The end of a bpf() call of a 32-bit program, on x86; a kernel that
	// cannot run 32-bit programs has no such call.
	{"lac_bpf_end_32", "__ia32_sys_bpf", BPF_TRACE_FEXIT},
}

// Leaves out the optional programs whose kernel function this kernel does
// not have, and remembers which.
leave_out_missing :: proc(d: ^Daemon, obj: ^Bpf_Object) {
	for optional in OPTIONAL_PROGRAMS {
		// Not every architecture has every program.
		prog := bpf_object__find_program_by_name(obj, optional.program)
		if prog != nil && libbpf_find_vmlinux_btf_id(optional.function, optional.attach) < 0 {
			bpf_program__set_autoload(prog, false)
			append(&d.left_out, optional.program)
		}
	}
}

PAGE_SIZE :: 4096

// The id the kernel gave a loaded program, or 0.
program_id :: proc(prog: ^Bpf_Program) -> u32 {
	info: Bpf_Info
	size: u32 = size_of(info)
	if bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &size) < 0 {
		return 0
	}
	return info.id
}

// The id the kernel gave a map, or 0.
map_id :: proc(m: ^Bpf_Map) -> u32 {
	info: Bpf_Info
	size: u32 = size_of(info)
	if bpf_map_get_info_by_fd(bpf_map__fd(m), &info, &size) < 0 {
		return 0
	}
	return info.id
}

// Remembers a link as it was when lacd made it.
remember_link :: proc(d: ^Daemon, prog: ^Bpf_Program, link: ^Bpf_Link) {
	info: Bpf_Info
	size: u32 = size_of(info)
	bpf_link_get_info_by_fd(bpf_link__fd(link), &info, &size)
	append(&d.attached, Attached{bpf_program__name(prog), link, info.id, info.prog_id})
	add_own_object(d, .Link, info.id, bpf_program__name(prog))
}

// Lists one of lac's own objects for the kernel side, and keeps its name for
// the records. lacd stops rather than run with one the kernel side would not
// know for its own. A link is named after its program.
add_own_object :: proc(d: ^Daemon, kind: Bpf_Object_Kind, id: u32, name: cstring) {
	if id == 0 {
		die(fmt.tprintf("find the id of %v %s", kind, name))
	}
	key := Own_Object{kind, id}
	present: u8 = 1
	if rc := bpf_map_update_elem(d.own_objects_fd, &key, &present, BPF_ANY); rc < 0 {
		die_code(fmt.tprintf("list %v %s as lac's own", kind, name), rc)
	}
	d.own_names[key] = name
}

// One of the kernel side's counters, and whether it could be read.
read_counter :: proc(d: ^Daemon, counter: Counter) -> (value: u64, ok: bool) {
	key := u32(counter)
	ok = bpf_map_lookup_elem(d.counters_fd, &key, &value) == 0
	return
}

// Does one harmless thing for each hook in CANARIES. Whether it succeeds
// does not matter: the kernel consults the hook before deciding.
set_off_hooks :: proc(d: ^Daemon) {
	// Asking about another process's program: an access check.
	target: [1]u8
	linux.readlink("/proc/1/exe", target[:])

	// A page nothing can touch, mapped and unmapped again.
	if page, errno := linux.mmap(0, PAGE_SIZE, {}, {.PRIVATE, .ANONYMOUS}); errno == .NONE {
		linux.munmap(page, PAGE_SIZE)
	}

	// The protection of lacd's own spare page, changed and changed back.
	if d.canary_page != nil {
		linux.mprotect(d.canary_page, PAGE_SIZE, {.READ})
		linux.mprotect(d.canary_page, PAGE_SIZE, {})
	}

	// A performance event that counts nothing, on lacd itself.
	Perf_Attr :: struct {
		type:   u32,
		size:   u32,
		config: u64,
		_:      [3]u64,
		flags:  u64,
		_:      [2]u64,
	}
	PERF_TYPE_SOFTWARE :: 1
	PERF_COUNT_SW_DUMMY :: 9
	PERF_DISABLED :: 1
	PERF_FLAG_FD_CLOEXEC :: 8
	attr := Perf_Attr {
		type   = PERF_TYPE_SOFTWARE,
		size   = size_of(Perf_Attr),
		config = PERF_COUNT_SW_DUMMY,
		flags  = PERF_DISABLED,
	}
	minus_one := ~uintptr(0)
	perf_fd := int(intrinsics.syscall(
		linux.SYS_perf_event_open,
		uintptr(&attr), 0, minus_one, minus_one, PERF_FLAG_FD_CLOEXEC,
	))
	if perf_fd >= 0 {
		linux.close(linux.Fd(perf_fd))
	}

	// The smallest eBPF program there is: "return 0".
	instructions := [2]u64{0xb7, 0x95}
	prog_fd := bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, nil, "GPL", &instructions, len(instructions), nil)
	if prog_fd >= 0 {
		linux.close(linux.Fd(prog_fd))
	}
}

// Sets off the hooks and writes the ones that did not notice as a JSON array.
write_silent_hooks :: proc(d: ^Daemon, b: ^strings.Builder) {
	canaries := CANARIES
	before: [len(CANARIES)]u64
	read_before: [len(CANARIES)]bool
	for canary, i in canaries {
		before[i], read_before[i] = read_counter(d, canary.counter)
	}
	set_off_hooks(d)

	// A hook counts as having noticed only if both counts could be read;
	// one that cannot be told apart from a silent hook is listed as one.
	strings.write_byte(b, '[')
	first := true
	for canary, i in canaries {
		if after, read_after := read_counter(d, canary.counter); read_before[i] && read_after && after != before[i] {
			continue
		}
		if !first {
			strings.write_byte(b, ',')
		}
		first = false
		fmt.sbprintf(b, `"%s"`, canary.hook)
	}
	strings.write_byte(b, ']')
}

// Writes the programs whose link is gone, or is no longer the link lacd
// made, as a JSON array.
write_lost_links :: proc(d: ^Daemon, b: ^strings.Builder) {
	strings.write_byte(b, '[')
	first := true
	for attached in d.attached {
		info: Bpf_Info
		size: u32 = size_of(info)
		rc := bpf_link_get_info_by_fd(bpf_link__fd(attached.link), &info, &size)
		if rc == 0 && info.id == attached.link_id && info.prog_id == attached.prog_id {
			continue
		}
		if !first {
			strings.write_byte(b, ',')
		}
		first = false
		write_json_string(b, transmute([]u8)string(attached.name))
	}
	strings.write_byte(b, ']')
}

heartbeat :: proc(d: ^Daemon) {
	d.heartbeat_due = now_ns(d) + d.heartbeat_interval
	d.heartbeats += 1

	processes_checked, modules_checked := compare_lists(d)

	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(
		&b,
		`{{"type":"heartbeat","count":%d,"uptime_ns":%d,"interval_s":%d,"last_seq":`,
		d.heartbeats, now_ns(d), d.heartbeat_interval / (1000 * MILLISECOND),
	)
	if d.seen_events {
		fmt.sbprintf(&b, "%d", d.last_seq)
	} else {
		strings.write_string(&b, "null")
	}
	// A count lacd could not read is null, never a zero it does not know.
	if dropped, ok := read_counter(d, .Dropped); ok {
		fmt.sbprintf(&b, `,"dropped":%d`, dropped)
	} else {
		strings.write_string(&b, `,"dropped":null`)
	}
	fmt.sbprintf(&b, `,"hooks_checked":%d,"hooks_silent":`, len(CANARIES))
	write_silent_hooks(d, &b)
	fmt.sbprintf(&b, `,"links_checked":%d,"links_lost":`, len(d.attached))
	write_lost_links(d, &b)
	strings.write_string(&b, `,"links_left_out":[`)
	for name, i in d.left_out {
		if i > 0 {
			strings.write_byte(&b, ',')
		}
		write_json_string(&b, transmute([]u8)string(name))
	}
	strings.write_byte(&b, ']')
	fmt.sbprintf(
		&b,
		`,"processes_checked":%v,"modules_checked":%v,"mismatches":%d}}`,
		processes_checked, modules_checked, d.mismatches,
	)
	emit(d, 0, strings.to_string(b), .Passing)
}

// Checks the argument of --heartbeat.
parse_heartbeat :: proc(text: string) -> (seconds: i64, ok: bool) {
	for ch in transmute([]u8)text {
		if ch < '0' || ch > '9' || seconds > 86400 {
			return 0, false
		}
		seconds = seconds * 10 + i64(ch - '0')
	}
	return seconds, text != "" && seconds > 0 && seconds <= 86400
}
