// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Events about the kernel itself rather than about one game: modules and
// eBPF programs being loaded, ways into kernel memory being opened, and
// performance events. Code that runs in the kernel can read any process, so
// a game cannot be judged without knowing what else was put there.

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"

// How often lacd looks whether the kernel's taint flags or lockdown mode
// changed.
KERNEL_STATE_INTERVAL :: 2000 * MILLISECOND

MAX_TRACKED_MODULES :: 4096

on_module_event :: proc(d: ^Daemon, ev: ^Module_Event) {
	from_file := .From_File in ev.flags
	path := ""
	if from_file && ev.path_len > 1 && int(ev.path_len) <= len(ev.path) {
		path = string(ev.path[:ev.path_len - 1])
	}

	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "module_load")
	strings.write_string(&b, `"name":`)
	write_json_string(&b, ev.name[:])
	fmt.sbprintf(&b, `,"taints":%d,"from_file":%v,"path":`, ev.taints, from_file)
	write_json_string_or_null(&b, path)
	fmt.sbprintf(&b, `,"file_ino":%d,"file_size":%d,`, ev.file_ino, ev.file_size)
	finish_with_actor(d, 0, &b, &ev.actor)

	// A module given to the kernel from memory has no file to hash, and lacd
	// does not read the memory it came from.
	request := Hash_Request{problem = HASH_MEMORY_BACKED}
	if from_file {
		request = look_at_module_file(d, ev, path)
	}
	r := begin_record(0)
	strings.write_string(&r.text, `{"type":"module","name":`)
	write_json_string(&r.text, ev.name[:])
	strings.write_string(&r.text, `,"path":`)
	write_json_string_or_null(&r.text, path)
	strings.write_byte(&r.text, ',')
	write_digest(d, r, request)
	strings.write_byte(&r.text, '}')
	finish_record(d, r)

	report_actor(d, &ev.actor)
	// Loading a module is the usual way the taint flags change.
	check_kernel_state(d)

	remember_loaded_module(d, string(cstring(raw_data(ev.name[:]))))
}

// Remembered until it is removed, to compare with the kernel's lists.
remember_loaded_module :: proc(d: ^Daemon, name: string) {
	if name in d.loaded_modules {
		return
	}
	if len(d.loaded_modules) >= MAX_TRACKED_MODULES {
		for old in d.loaded_modules {
			delete(old)
		}
		clear(&d.loaded_modules)
	}
	d.loaded_modules[strings.clone(name)] = {}
}

on_module_free_event :: proc(d: ^Daemon, ev: ^Module_Free_Event) {
	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "module_free")
	strings.write_string(&b, `"name":`)
	write_json_string(&b, ev.name[:])
	strings.write_byte(&b, ',')
	finish_with_actor(d, 0, &b, &ev.actor)

	if name := string(cstring(raw_data(ev.name[:]))); name in d.loaded_modules {
		key, _ := delete_key(&d.loaded_modules, name)
		delete(key)
	}
}

// The kernel has already read the file by the time lacd hears of it, and all
// lacd has is a path, which can be made to lead somewhere else afterwards. So
// the kernel side records which file it was and when it last changed, and
// only a file that still matches is hashed.
look_at_module_file :: proc(d: ^Daemon, ev: ^Module_Event, path: string) -> (request: Hash_Request) {
	if path == "" {
		return {problem = HASH_UNREADABLE}
	}
	// The kernel marks the path of a file that no longer has a name.
	if strings.has_suffix(path, " (deleted)") {
		return {problem = HASH_GONE}
	}
	identity := File_Identity {
		ino        = ev.file_ino,
		size       = ev.file_size,
		ctime_sec  = ev.file_ctime_sec,
		ctime_nsec = ev.file_ctime_nsec,
	}
	// The path is as the loading process saw it, which matters if it runs in
	// a container. That process has often exited already; then the path is
	// tried as lacd sees it.
	request = look_at_file(d, fmt.ctprintf("/proc/%d/root%s", ev.actor.tgid, path), &identity)
	if !request.pending && request.digest == "" && request.problem != HASH_NOT_A_FILE && request.problem != HASH_TOO_LARGE {
		request = look_at_file(d, fmt.ctprintf("%s", path), &identity)
	}
	return
}

on_bpf_prog_event :: proc(d: ^Daemon, ev: ^Bpf_Prog_Event) {
	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "bpf_prog")
	fmt.sbprintf(
		&b,
		`"prog_type":"%s","prog_type_number":%d,"attach_type":%d,"name":`,
		bpf_prog_type_name(ev.prog_type), ev.prog_type, ev.attach_type,
	)
	write_json_string(&b, ev.name[:])
	strings.write_byte(&b, ',')
	finish_with_actor(d, 0, &b, &ev.actor)

	report_actor(d, &ev.actor)
}

// enum bpf_prog_type in include/uapi/linux/bpf.h; the numbers never change.
bpf_prog_type_name :: proc(type: u32) -> string {
	@(static, rodata)
	names := [?]string {
		"unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint", "xdp",
		"perf_event", "cgroup_skb", "cgroup_sock", "lwt_in", "lwt_out", "lwt_xmit", "sock_ops",
		"sk_skb", "cgroup_device", "sk_msg", "raw_tracepoint", "cgroup_sock_addr", "lwt_seg6local",
		"lirc_mode2", "sk_reuseport", "flow_dissector", "cgroup_sysctl", "raw_tracepoint_writable",
		"cgroup_sockopt", "tracing", "struct_ops", "ext", "lsm", "sk_lookup", "syscall", "netfilter",
	}
	return names[type] if int(type) < len(names) else "other"
}

on_kernel_access_event :: proc(d: ^Daemon, ev: ^Kernel_Access_Event) {
	access := "other"
	switch ev.access {
	case .Dev_Mem:
		access = "dev_mem"
	case .Kcore:
		access = "kcore"
	case .Msr:
		access = "msr"
	case .Ioport:
		access = "ioport"
	case .Pci_Access:
		access = "pci_access"
	case .Kexec:
		access = "kexec"
	case .Unsigned_Module:
		access = "unsigned_module"
	case .Kprobes:
		access = "kprobes"
	case .Bpf_Read_Kernel:
		access = "bpf_read_kernel"
	case .Bpf_Write_User:
		access = "bpf_write_user"
	case .Debugger_Read:
		access = "debugger_read"
	case .Debugger_Write:
		access = "debugger_write"
	case .Acpi_Tables:
		access = "acpi_tables"
	case .Mmiotrace:
		access = "mmiotrace"
	}

	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "kernel_access")
	fmt.sbprintf(&b, `"access":"%s",`, access)
	finish_with_actor(d, 0, &b, &ev.actor)

	report_actor(d, &ev.actor)
}

on_perf_event :: proc(d: ^Daemon, ev: ^Perf_Event) {
	pmu := pmu_name(d, ev.type)

	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "perf")
	fmt.sbprintf(
		&b,
		`"session":%d,"target_tgid":%d,"pmu":"%s","pmu_type":%d,"config":%d,"bp_type":%d,"actor_session":%d,`,
		ev.target_session, ev.target_tgid, pmu, ev.type, ev.config, ev.bp_type, ev.actor_session,
	)
	finish_with_actor(d, ev.target_session, &b, &ev.actor)

	report_actor(d, &ev.actor)
}

PMU_DIRECTORY :: "/sys/bus/event_source/devices"

// What the kernel calls the kind of performance event numbered `type`, such
// as "software", "breakpoint", "uprobe", or "cpu" for the processor's own
// counters. The kernel hands out most of these numbers as drivers register,
// and replaces the number a caller asked for with the one it settled on, so
// the names are looked up rather than assumed.
pmu_name :: proc(d: ^Daemon, type: u32) -> string {
	if name, ok := d.pmus[type]; ok {
		return name
	}
	// A driver loaded since lacd last looked may have added one.
	for _, name in d.pmus {
		delete(name)
	}
	clear(&d.pmus)
	entries, _ := os.read_all_directory_by_path(PMU_DIRECTORY, context.temp_allocator)
	for entry in entries {
		if number, ok := read_pmu_type(entry.name); ok && number not_in d.pmus {
			d.pmus[number] = strings.clone(entry.name)
		}
	}
	return d.pmus[type] or_else "other"
}

read_pmu_type :: proc(name: string) -> (type: u32, ok: bool) {
	path := strings.concatenate({PMU_DIRECTORY, "/", name, "/type"}, context.temp_allocator)
	data, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil {
		return 0, false
	}
	value := strconv.parse_u64_of_base(strings.trim_space(string(data)), 10) or_return
	return u32(value), true
}

// The parts of the platform record that can change while the machine runs.
// The taint flags come first; the tests look for them there.
kernel_state :: proc() -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, `"tainted":`)
	write_number(&b, "/proc/sys/kernel/tainted")
	strings.write_string(&b, `,"lockdown":`)
	write_lockdown(&b)
	strings.write_string(&b, `,"iommu":`)
	write_iommu(&b)
	return strings.to_string(b)
}

// Prints a kernel_state record if the state is not what was last printed.
check_kernel_state :: proc(d: ^Daemon) {
	d.state_check_due = now_ns(d) + KERNEL_STATE_INTERVAL
	state := kernel_state()
	if state == d.kernel_state {
		return
	}
	delete(d.kernel_state)
	d.kernel_state = strings.clone(state)
	emitf(d, 0, `{{"type":"kernel_state",%s}}`, state)
}
