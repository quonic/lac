// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Which processes and modules exist is something any user can read, so lacd
// does not report it. What it does report is when those readable lists do
// not match what the kernel side of lac sees, because that means something
// is being kept out of them. The comparing itself is in lacd/crosscheck.
//
// It also lists, once at startup, the eBPF programs that were loaded before
// lacd was; an ordinary user cannot see those.

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/linux"

import "crosscheck"

MAX_REPORTED_MISMATCHES :: 4096

// Prints a mismatch record, unless the same one was printed before.
report_mismatch :: proc(d: ^Daemon, record: string) {
	if record in d.reported {
		return
	}
	if len(d.reported) >= MAX_REPORTED_MISMATCHES {
		for old in d.reported {
			delete(old)
		}
		clear(&d.reported)
	}
	d.reported[strings.clone(record)] = {}
	d.mismatches += 1
	emit(d, 0, record)
}

// The names in a directory. The result lasts until the temporary allocator
// is next emptied.
list_directory :: proc(path: cstring) -> (names: []string, ok: bool) {
	fd, errno := linux.open(path, {.DIRECTORY, .CLOEXEC})
	if errno != .NONE {
		return nil, false
	}
	defer linux.close(fd)

	result := make([dynamic]string, context.temp_allocator)
	buffer := make([]u8, 32768, context.temp_allocator)
	for {
		n, read_errno := linux.getdents(fd, buffer)
		if read_errno == .EINTR {
			continue
		}
		if read_errno != .NONE {
			return nil, false
		}
		if n == 0 {
			break
		}
		offset := 0
		for entry in linux.dirent_iterate_buf(buffer[:n], &offset) {
			name := linux.dirent_name(entry)
			if name != "." && name != ".." {
				append(&result, strings.clone(name, context.temp_allocator))
			}
		}
	}
	return result[:], true
}

// Every process, as the kernel side lists them. Those that belong to a
// session are also noted in `in_sessions`, if given, by process id.
list_kernel_tasks :: proc(d: ^Daemon, in_sessions: ^map[u32]u64 = nil) -> (tasks: []crosscheck.Task, ok: bool) {
	data := read_iterator(d.task_iterator) or_return
	result := make([dynamic]crosscheck.Task, context.temp_allocator)
	for offset := 0; offset + size_of(Listed_Task) <= len(data); offset += size_of(Listed_Task) {
		record := (^Listed_Task)(&data[offset])
		append(&result, crosscheck.Task{record.tgid, record.start_ns})
		if in_sessions != nil && record.session != 0 {
			in_sessions[record.tgid] = record.session
		}
	}
	// There is always at least lacd itself.
	return result[:], len(result) > 0
}

// Every process, as /proc lists them.
list_proc_pids :: proc() -> (pids: []u32, ok: bool) {
	names := list_directory("/proc") or_return
	result := make([dynamic]u32, context.temp_allocator)
	for name in names {
		if pid, numeric := strconv.parse_u64_of_base(name, 10); numeric {
			append(&result, u32(pid))
		}
	}
	return result[:], len(result) > 0
}

// Compares the lists, and has them compared again soon if that found
// something that does not count yet. False for a list that could not be had.
compare_lists :: proc(d: ^Daemon) -> (processes_checked: bool, modules_checked: bool) {
	new_processes, new_modules: bool
	processes_checked, new_processes = check_processes(d)
	modules_checked, new_modules = check_modules(d)
	d.recheck_due = crosscheck.recheck_due(now_ns(d), d.heartbeat_due, new_processes || new_modules)
	return
}

// Compares the two lists of processes. Not `checked` if they could not be
// had; `found_new` if there is a finding the last time did not make.
check_processes :: proc(d: ^Daemon) -> (checked: bool, found_new: bool) {
	before := list_kernel_tasks(d) or_return
	listed := list_proc_pids() or_return
	in_sessions := make(map[u32]u64, context.temp_allocator)
	after := list_kernel_tasks(d, &in_sessions) or_return
	forget_ended(d, in_sessions)

	// A finding counts once it has been made twice in a row.
	unlisted := crosscheck.unlisted_tasks(before, after, listed, context.temp_allocator)
	found_new = crosscheck.any_new(d.unlisted_tasks[:], unlisted)
	for task in crosscheck.persisting(d.unlisted_tasks[:], unlisted, context.temp_allocator) {
		// Whether the process can still be asked for by number says whether
		// only the listing leaves it out.
		_, start_ticks, found := read_stat(task.tgid)
		reachable := found && start_ticks == task.start_ns / NS_PER_CLOCK_TICK
		report_mismatch(d, fmt.tprintf(
			`{{"type":"mismatch","check":"process","problem":"not_in_proc","tgid":%d,"start_ns":%d,"reachable":%v}}`,
			task.tgid, task.start_ns, reachable,
		))
	}
	clear(&d.unlisted_tasks)
	append(&d.unlisted_tasks, ..unlisted)

	// For these the start time comes from /proc, in its own unit; it only
	// serves to tell one process from the next with the same number.
	unknown := make([dynamic]crosscheck.Task, context.temp_allocator)
	for pid in crosscheck.unknown_pids(before, after, listed, context.temp_allocator) {
		if _, start_ticks, found := read_stat(pid); found {
			append(&unknown, crosscheck.Task{pid, start_ticks})
		}
	}
	found_new = found_new || crosscheck.any_new(d.unknown_tasks[:], unknown[:])
	for task in crosscheck.persisting(d.unknown_tasks[:], unknown[:], context.temp_allocator) {
		report_mismatch(d, fmt.tprintf(
			`{{"type":"mismatch","check":"process","problem":"not_in_kernel_list","tgid":%d}}`,
			task.tgid,
		))
	}
	clear(&d.unknown_tasks)
	append(&d.unknown_tasks, ..unknown[:])
	return true, found_new
}

// lacd hears of a process ending through an event, and an event can be lost
// when the buffer is full. So what it keeps per process and per session is
// also dropped once the kernel no longer lists the process.
forget_ended :: proc(d: ^Daemon, in_sessions: map[u32]u64) {
	ended := make([dynamic]u32, context.temp_allocator)
	for tgid, p in d.processes {
		if session, alive := in_sessions[tgid]; !alive || session != p.session {
			append(&ended, tgid)
		}
	}
	for tgid in ended {
		session := d.processes[tgid].session
		forget_process(d, tgid)
		close_log_if_over(d, session)
	}
}

// The first word of each line of /proc/modules.
list_proc_modules :: proc() -> (names: []string, ok: bool) {
	data, err := os.read_entire_file("/proc/modules", context.temp_allocator)
	if err != nil {
		return nil, false
	}
	result := make([dynamic]string, context.temp_allocator)
	text := string(data)
	for line in strings.split_lines_iterator(&text) {
		if space := strings.index_byte(line, ' '); space > 0 {
			append(&result, line[:space])
		}
	}
	return result[:], true
}

// The loaded modules under /sys/module. Parts built into the kernel have
// entries there as well; only a loaded module has a state.
list_sysfs_modules :: proc() -> (names: []string, ok: bool) {
	entries := list_directory("/sys/module") or_return
	result := make([dynamic]string, context.temp_allocator)
	for name in entries {
		if linux.access(fmt.ctprintf("/sys/module/%s/initstate", name)) == .NONE {
			append(&result, name)
		}
	}
	return result[:], true
}

// Compares the lists of modules, as check_processes does processes.
check_modules :: proc(d: ^Daemon) -> (checked: bool, found_new: bool) {
	proc_modules := list_proc_modules() or_return
	sysfs := list_sysfs_modules() or_return
	loaded := make([dynamic]string, context.temp_allocator)
	for name in d.loaded_modules {
		append(&loaded, name)
	}

	found := crosscheck.module_mismatches(proc_modules, sysfs, loaded[:], context.temp_allocator)
	found_new = crosscheck.any_new(d.module_mismatches[:], found)
	for mismatch in crosscheck.persisting(d.module_mismatches[:], found, context.temp_allocator) {
		problem := ""
		switch mismatch.problem {
		case .Not_In_Proc_Modules:
			problem = "not_in_proc_modules"
		case .Not_In_Sysfs:
			problem = "not_in_sysfs"
		case .Loaded_But_Unlisted:
			problem = "loaded_but_unlisted"
		}
		b := strings.builder_make(context.temp_allocator)
		fmt.sbprintf(&b, `{{"type":"mismatch","check":"module","problem":"%s","name":`, problem)
		write_json_string(&b, transmute([]u8)mismatch.name)
		strings.write_byte(&b, '}')
		report_mismatch(d, strings.to_string(b))
	}

	// Kept for the next time, so the names must outlive this round.
	for old in d.module_mismatches {
		delete(old.name)
	}
	clear(&d.module_mismatches)
	for mismatch in found {
		append(&d.module_mismatches, crosscheck.Module_Mismatch{strings.clone(mismatch.name), mismatch.problem})
	}
	return true, found_new
}

// Prints one record for each eBPF program that is loaded and is not lacd's
// own. Run once at startup; later loads arrive as bpf_prog events.
print_existing_bpf_progs :: proc(d: ^Daemon) {
	data, ok := read_iterator(d.prog_iterator)
	if !ok {
		emit(d, 0, `{"type":"existing_bpf_progs","listed":false}`, .Pinned)
		return
	}
	count := 0
	for offset := 0; offset + size_of(Listed_Prog) <= len(data); offset += size_of(Listed_Prog) {
		record := (^Listed_Prog)(&data[offset])
		if record.id in d.own_programs {
			continue
		}
		count += 1
		b := strings.builder_make(context.temp_allocator)
		fmt.sbprintf(
			&b,
			`{{"type":"existing_bpf_prog","id":%d,"prog_type":"%s","prog_type_number":%d,"attach_type":%d,"name":`,
			record.id, bpf_prog_type_name(record.prog_type), record.prog_type, record.attach_type,
		)
		write_json_string(&b, record.name[:])
		fmt.sbprintf(&b, `,"uid":%d,"loaded_boot_ns":%d}}`, record.uid, record.load_time_ns)
		emit(d, 0, strings.to_string(b), .Pinned)
	}
	emit(d, 0, fmt.tprintf(`{{"type":"existing_bpf_progs","listed":true,"count":%d}}`, count), .Pinned)
}
