// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// What lacd knows about the processes of registered games: which files each
// has mapped as executable, and how much executable memory it has that no
// file backs. The kernel's events only say that a process changed its address
// space; the facts come from asking the kernel for the process's mappings
// afterwards (see lac_dump_exec_vmas in bpf/lac.bpf.c).

import "core:fmt"
import "core:strings"
import "core:sys/linux"

// A file as the kernel identifies it within one snapshot.
File_Id :: struct {
	dev: u32,
	ino: u64,
}

Anon_Summary :: struct {
	regions:          int,
	writable_regions: int,
	bytes:            u64,
}

Process :: struct {
	session:          u64,
	// Files already reported as mapped executable in this process.
	files:            map[File_Id]struct{},
	anon:             Anon_Summary,
	snapshot_pending: bool,
	snapshot_due:     i64, // in now_ns() time
	// Take one more snapshot after the kernel's rate limit has run out.
	follow_up:        bool,
}

MILLISECOND :: 1_000_000

// An event arrives before the mapping it announces exists, and library
// loading produces a burst of them. Waiting a moment covers both.
SNAPSHOT_DELAY :: 50 * MILLISECOND

// Just past MAP_EVENT_INTERVAL_NS in bpf/lac.bpf.c: late enough to see
// whatever a suppressed event would have announced.
FOLLOW_UP_DELAY :: 1100 * MILLISECOND

track_process :: proc(d: ^Daemon, tgid: u32, session: u64) -> ^Process {
	if p, ok := d.processes[tgid]; ok {
		if p.session == session {
			return p
		}
		forget_process(d, tgid)
	}
	p := new(Process)
	p.session = session
	d.processes[tgid] = p
	return p
}

forget_process :: proc(d: ^Daemon, tgid: u32) {
	if p, ok := d.processes[tgid]; ok {
		delete(p.files)
		free(p)
		delete_key(&d.processes, tgid)
	}
}

schedule_snapshot :: proc(d: ^Daemon, p: ^Process, follow_up: bool) {
	due := now_ns(d) + SNAPSHOT_DELAY
	if !p.snapshot_pending || due < p.snapshot_due {
		p.snapshot_due = due
	}
	p.snapshot_pending = true
	p.follow_up = p.follow_up || follow_up
}

// Milliseconds until the next snapshot is due, or -1 if none is pending.
next_snapshot_timeout :: proc(d: ^Daemon) -> i32 {
	now := now_ns(d)
	timeout: i64 = -1
	for _, p in d.processes {
		if !p.snapshot_pending {
			continue
		}
		wait := max(p.snapshot_due - now, 0)
		wait = (wait + MILLISECOND - 1) / MILLISECOND
		if timeout < 0 || wait < timeout {
			timeout = wait
		}
	}
	return i32(timeout)
}

run_due_snapshots :: proc(d: ^Daemon) {
	now := now_ns(d)
	for tgid, p in d.processes {
		if !p.snapshot_pending || p.snapshot_due > now {
			continue
		}
		if p.follow_up {
			p.follow_up = false
			p.snapshot_due = now + FOLLOW_UP_DELAY
		} else {
			p.snapshot_pending = false
		}
		snapshot(d, tgid, p)
	}
}

on_process_event :: proc(d: ^Daemon, ev: ^Process_Event) {
	switch ev.change {
	case .Fork:
		// A new process starts with its parent's mappings, which are
		// already reported.
		child := track_process(d, ev.tgid, ev.session)
		if parent, ok := d.processes[ev.parent_tgid]; ok && parent != child {
			for id in parent.files {
				child.files[id] = {}
			}
			child.anon = parent.anon
		}
	case .Exec:
		// Everything it had mapped is gone.
		p := track_process(d, ev.tgid, ev.session)
		clear(&p.files)
		p.anon = {}
		schedule_snapshot(d, p, false)
	case .Exit:
		forget_process(d, ev.tgid)
		close_log_if_over(d, ev.session)
	}
}

// Asks the kernel for the executable mappings of a process and reports what
// is new since the last time.
snapshot :: proc(d: ^Daemon, tgid: u32, p: ^Process) {
	info := Bpf_Iter_Task_Info {
		tid = tgid,
	}
	data, _ := read_iterator(d.vma_iterator, &info)
	// A live process has at least its own program mapped; nothing at all
	// means it is gone.
	if len(data) < size_of(Vma_Record) {
		return
	}

	anon: Anon_Summary
	for offset := 0; offset + size_of(Vma_Record) <= len(data); offset += size_of(Vma_Record) {
		record := (^Vma_Record)(&data[offset])
		if .File not_in record.flags {
			anon.regions += 1
			anon.bytes += record.end - record.start
			if .Writable in record.flags {
				anon.writable_regions += 1
			}
			continue
		}
		id := File_Id{record.dev, record.ino}
		if id in p.files {
			continue
		}
		p.files[id] = {}
		report_mapping(d, tgid, p.session, record)
	}

	if anon != p.anon {
		p.anon = anon
		emitf(
			d, p.session,
			`{{"type":"anon_exec","session":%d,"tgid":%d,"regions":%d,"bytes":%d,"writable_regions":%d}}`,
			p.session, tgid, anon.regions, anon.bytes, anon.writable_regions,
		)
	}
}

report_mapping :: proc(d: ^Daemon, tgid: u32, session: u64, record: ^Vma_Record) {
	// The kernel resolves this link to the mapped file itself, whatever has
	// happened to its name since, and names it as the process sees it.
	link := fmt.ctprintf("/proc/%d/map_files/%x-%x", tgid, record.start, record.end)

	path := read_link(link)
	if .Deleted in record.flags {
		path = strings.trim_suffix(path, " (deleted)")
	}

	digest, problem: string
	if .Memory in record.flags {
		problem = HASH_MEMORY_BACKED
	} else {
		digest, problem = hash_file(d, link)
	}

	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, `{{"type":"mapping","session":%d,"tgid":%d,"path":`, session, tgid)
	write_json_string_or_null(&b, path)
	fmt.sbprintf(&b, `,"dev":%d,"ino":%d,"deleted":`, record.dev, record.ino)
	write_json_bool(&b, .Deleted in record.flags)
	strings.write_string(&b, `,"memory_backed":`)
	write_json_bool(&b, .Memory in record.flags)
	strings.write_string(&b, `,"writable":`)
	write_json_bool(&b, .Writable in record.flags)
	strings.write_byte(&b, ',')
	write_json_digest(&b, digest, problem)
	strings.write_byte(&b, '}')
	emit(d, session, strings.to_string(b))
}

// Runs one of the kernel side's iterator programs and returns everything it
// wrote. `task` narrows a task iterator to one process. The result lasts
// until the temporary allocator is next emptied.
read_iterator :: proc(prog: ^Bpf_Program, task: ^Bpf_Iter_Task_Info = nil) -> (data: []u8, ok: bool) {
	opts := Bpf_Iter_Attach_Opts {
		sz = size_of(Bpf_Iter_Attach_Opts),
	}
	if task != nil {
		opts.link_info = task
		opts.link_info_len = size_of(task^)
	}
	link := bpf_program__attach_iter(prog, &opts)
	if link == nil {
		return nil, false
	}
	defer bpf_link__destroy(link)
	iter_fd := bpf_iter_create(bpf_link__fd(link))
	if iter_fd < 0 {
		return nil, false
	}
	fd := linux.Fd(iter_fd)
	defer linux.close(fd)

	buffer := make([dynamic]u8, context.temp_allocator)
	chunk: [8192]u8
	for {
		n, errno := linux.read(fd, chunk[:])
		if errno == .EINTR || errno == .EAGAIN {
			continue
		}
		if errno != .NONE {
			return nil, false
		}
		if n == 0 {
			break
		}
		append(&buffer, ..chunk[:n])
	}
	return buffer[:], true
}
