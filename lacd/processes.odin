// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// What lacd knows about the processes of registered games: which files each
// has mapped as executable, and how much executable memory it has that no
// file backs. The kernel's events say that a process changed its address
// space, and which file it mapped; the facts come from asking the kernel for
// the process's mappings afterwards (see lac_dump_exec_vmas in
// bpf/lac.bpf.c). A file that is no longer mapped by then is reported from
// what its event said.

import "core:fmt"
import "core:slice"
import "core:strings"
import "core:sys/linux"

// A file as the kernel identifies it within one snapshot.
File_Id :: struct {
	dev: u32,
	ino: u64,
}

// A file as named and numbered where the process sees it. On overlayfs the
// kernel's list names the file underneath, on another device, while the
// event about mapping it names the overlay's.
Seen_File :: struct {
	ino:  u64,
	path: string,
}

Anon_Summary :: struct {
	regions:          int,
	writable_regions: int,
	bytes:            u64,
}

// A file mapping as its event described it, kept until the next snapshot.
Recorded_Mapping :: struct {
	file:  File_Identity,
	path:  string,
	flags: Map_Flags,
}

// A process that maps more files than this between two snapshots is
// covered by the snapshot alone for the rest.
MAX_RECORDED_MAPPINGS :: 1024

Process :: struct {
	session:          u64,
	// Changes when the process runs another program; see settle_mapping.
	serial:           u64,
	// Files already reported as mapped executable in this process, with
	// the digest reported, owned here: "" until the worker has read the
	// file.
	files:            map[File_Id]string,
	// Files to hash again at the next snapshot, as they were changed.
	recheck:          map[File_Id]struct{},
	// The same files by inode number and path, with the path owned here.
	seen:             map[Seen_File]struct{},
	// Files that events said were mapped since the last snapshot.
	recorded:         [dynamic]Recorded_Mapping,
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
	p.serial = next_process_serial(d)
	d.processes[tgid] = p
	return p
}

forget_process :: proc(d: ^Daemon, tgid: u32) {
	if p, ok := d.processes[tgid]; ok {
		clear_recorded(p)
		delete(p.recorded)
		clear_seen(p)
		delete(p.seen)
		clear_files(p)
		delete(p.files)
		delete(p.recheck)
		free(p)
		delete_key(&d.processes, tgid)
	}
}

next_process_serial :: proc(d: ^Daemon) -> u64 {
	d.process_serial += 1
	return d.process_serial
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
			for id, digest in parent.files {
				if id not_in child.files {
					child.files[id] = strings.clone(digest)
				}
			}
			for f in parent.seen {
				child.seen[{f.ino, strings.clone(f.path)}] = {}
			}
			child.anon = parent.anon
		}
	case .Exec:
		// Everything it had mapped is gone. What events recorded is kept
		// for the next snapshot: the new program is mapped before this
		// event, and the next snapshot lists it.
		p := track_process(d, ev.tgid, ev.session)
		p.serial = next_process_serial(d)
		clear_files(p)
		clear_seen(p)
		p.anon = {}
		schedule_snapshot(d, p, false)
	case .Exit:
		if p, ok := d.processes[ev.tgid]; ok && p.session == ev.session {
			report_unlisted(d, ev.tgid, p)
		}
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
	// What the kernel lists is reported from there; what events said was
	// mapped and is no longer listed, after it.
	defer report_unlisted(d, tgid, p)
	defer clear(&p.recheck)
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
		reported := id in p.files
		if reported && id not_in p.recheck {
			continue
		}
		path, request := inspect_mapping(d, tgid, record)
		if reported {
			// Hashed again because the file was changed; reported again
			// only if the hash did change. Once for all its mappings.
			delete_key(&p.recheck, id)
		} else if path != "" {
			p.seen[{record.ino, strings.clone(path)}] = {}
		}
		report_mapping(
			d, tgid, p, path, id,
			.Deleted in record.flags, .Memory in record.flags, .Writable in record.flags, false,
			request, reported,
		)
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

// The path of a listed mapping, and what it takes to name its hash. The path
// lasts until the temporary allocator is next emptied.
inspect_mapping :: proc(d: ^Daemon, tgid: u32, record: ^Vma_Record) -> (path: string, request: Hash_Request) {
	// The kernel resolves this link to the mapped file itself, whatever has
	// happened to its name since, and names it as the process sees it.
	link := fmt.ctprintf("/proc/%d/map_files/%x-%x", tgid, record.start, record.end)

	path = read_link(link)
	if .Deleted in record.flags {
		path = strings.trim_suffix(path, " (deleted)")
	}
	request = Hash_Request{problem = HASH_MEMORY_BACKED}
	if .Memory not_in record.flags {
		request = look_at_file(d, link)
	}
	return
}

// Reports with a `mapping` record that process `p` has the file `id`
// mapped, once the file's digest is known, and remembers that digest as
// reported. After a change (`recheck`), the record is left out if the digest
// is the one reported before.
report_mapping :: proc(
	d: ^Daemon, tgid: u32, p: ^Process, path: string, id: File_Id,
	deleted, memory_backed, writable, unmapped: bool, request: Hash_Request, recheck: bool,
) {
	note := Mapping_Note {
		tgid    = tgid,
		serial  = p.serial,
		id      = id,
		recheck = recheck,
	}
	if recheck {
		note.previous = strings.clone(p.files[id])
	} else if id not_in p.files {
		// Reported from now on, as far as later snapshots go; the digest
		// is filled in once it is known.
		p.files[id] = ""
	}
	if !request.pending {
		print := settle_mapping(d, &note, request.digest)
		delete(note.previous)
		if !print {
			return
		}
	}

	r := begin_record(p.session)
	if request.pending {
		r.mapping = note
	}
	b := &r.text
	fmt.sbprintf(b, `{{"type":"mapping","session":%d,"tgid":%d,"path":`, p.session, tgid)
	write_json_string_or_null(b, path)
	fmt.sbprintf(b, `,"dev":%d,"ino":%d,"deleted":`, id.dev, id.ino)
	write_json_bool(b, deleted)
	strings.write_string(b, `,"memory_backed":`)
	write_json_bool(b, memory_backed)
	strings.write_string(b, `,"writable":`)
	write_json_bool(b, writable)
	strings.write_string(b, `,"unmapped":`)
	write_json_bool(b, unmapped)
	strings.write_byte(b, ',')
	write_digest(d, r, request)
	strings.write_byte(b, '}')
	finish_record(d, r)
}

// What a `mapping` record waiting for its digest is about.
Mapping_Note :: struct {
	tgid:     u32,
	serial:   u64,
	id:       File_Id,
	recheck:  bool,
	// After a change, the digest reported before, owned here.
	previous: string,
}

// Whether a `mapping` record whose file turned out to have `digest` is
// printed. If it is, the digest is remembered as the one reported, unless
// the process has exited or run another program since lacd looked.
settle_mapping :: proc(d: ^Daemon, note: ^Mapping_Note, digest: string) -> bool {
	if note.recheck && digest == note.previous {
		return false
	}
	if p, ok := d.processes[note.tgid]; ok && p.serial == note.serial {
		if reported, has := &p.files[note.id]; has {
			delete(reported^)
			reported^ = strings.clone(digest)
		}
	}
	return true
}

record_mapped_file :: proc(p: ^Process, ev: ^Map_Event, path: string) {
	if len(p.recorded) >= MAX_RECORDED_MAPPINGS {
		return
	}
	append(&p.recorded, Recorded_Mapping{file = ev.file, path = strings.clone(path), flags = ev.flags})
}

clear_files :: proc(p: ^Process) {
	for _, digest in p.files {
		delete(digest)
	}
	clear(&p.files)
}

clear_seen :: proc(p: ^Process) {
	for f in p.seen {
		delete(f.path)
	}
	clear(&p.seen)
}

clear_recorded :: proc(p: ^Process) {
	for r in p.recorded {
		delete(r.path)
	}
	clear(&p.recorded)
}

// Reports the files that events said were mapped and that have not been
// reported, because the mapping was gone before lacd looked. They are found
// by the path in the event, and hashed only if the file there is still the
// one that was mapped.
report_unlisted :: proc(d: ^Daemon, tgid: u32, p: ^Process) {
	defer clear_recorded(p)
	for &r in p.recorded {
		id := File_Id{r.file.dev, r.file.ino}
		deleted := .Deleted in r.flags
		memory := .Memory in r.flags
		path := strings.trim_suffix(r.path, " (deleted)") if deleted else r.path
		seen := Seen_File{r.file.ino, path}
		if id in p.files || seen in p.seen {
			continue
		}
		request := Hash_Request{problem = HASH_MEMORY_BACKED}
		if !memory {
			request = look_at_recorded_file(d, tgid, r.path, &r.file)
		}
		report_mapping(
			d, tgid, p, path, id,
			deleted, memory, .Writable in r.flags, true,
			request, false,
		)
	}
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

on_mapped_file_write_event :: proc(d: ^Daemon, ev: ^Mapped_File_Write_Event, exe: string) {
	change := "unknown"
	switch ev.change {
	case .Open:
		change = "open"
	case .Write:
		change = "write"
	case .Truncate:
		change = "truncate"
	case .Shared_Mapping:
		change = "shared_mapping"
	case .Shared_Mapping_Before:
		change = "shared_mapping_before"
	}

	// The sessions that mapped the file, as the kernel side marked it. If
	// more did than it has room for, the rest are found among the
	// processes lacd knows of. The inode number is enough there: on
	// overlayfs the device differs between what the processes list and
	// what was written to.
	sessions := make([dynamic]u64, context.temp_allocator)
	for session in ev.sessions {
		if session != 0 && !slice.contains(sessions[:], session) {
			append(&sessions, session)
		}
	}
	for _, p in d.processes {
		if ev.overflow == 0 && !slice.contains(sessions[:], p.session) {
			continue
		}
		for id in p.files {
			if id.ino != ev.file.ino {
				continue
			}
			if !slice.contains(sessions[:], p.session) {
				append(&sessions, p.session)
			}
			// Hash it again once the change is likely done.
			p.recheck[id] = {}
			schedule_snapshot(d, p, false)
		}
	}

	for session in sessions {
		b := strings.builder_make(context.temp_allocator)
		begin_event(&b, &ev.header, "mapped_file_write")
		fmt.sbprintf(
			&b, `"session":%d,"change":"%s","dev":%d,"ino":%d,"size":%d,"actor_session":%d,`,
			session, change, ev.file.dev, ev.file.ino, ev.file.size, ev.actor_session,
		)
		finish_with_actor(d, session, &b, &ev.actor)
		// Each session that is told of the write is told who made it.
		report_actor(d, &ev.actor, session, exe)
	}
}
