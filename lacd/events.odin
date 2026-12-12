// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Turns the kernel side's records into JSON lines, and passes them on to the
// parts of lacd that follow up on them.

import "base:runtime"
import "core:c"
import "core:fmt"
import "core:strings"

handle_event :: proc "c" (ctx: rawptr, data: rawptr, size: c.size_t) -> c.int {
	context = runtime.default_context()
	d := (^Daemon)(ctx)

	if size < size_of(Event_Header) {
		return 0
	}
	header := (^Event_Header)(data)
	d.last_seq = header.seq
	d.seen_events = true

	switch header.kind {
	case .Access:
		if size >= size_of(Access_Event) {
			ev := (^Access_Event)(data)
			on_access_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Exec_Map:
		if size >= size_of(Map_Event) {
			ev := (^Map_Event)(data)
			on_map_event(d, ev, event_path(data, size, size_of(ev^), ev.path_len))
		}
	case .Process:
		if size >= size_of(Process_Event) {
			ev := (^Process_Event)(data)
			print_process_event(d, ev)
			on_process_event(d, ev)
		}
	case .Module:
		if size >= size_of(Module_Event) {
			ev := (^Module_Event)(data)
			on_module_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Connect:
		if size >= size_of(Connect_Event) {
			ev := (^Connect_Event)(data)
			on_connect_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Connect_Out:
		if size >= size_of(Connect_Out_Event) {
			ev := (^Connect_Out_Event)(data)
			on_connect_out_event(d, ev, event_path(data, size, size_of(ev^), ev.listener.exe_path_len))
		}
	case .Module_Free:
		if size >= size_of(Module_Free_Event) {
			on_module_free_event(d, (^Module_Free_Event)(data))
		}
	case .Bpf_Prog:
		if size >= size_of(Bpf_Prog_Event) {
			ev := (^Bpf_Prog_Event)(data)
			on_bpf_prog_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Kernel_Access:
		if size >= size_of(Kernel_Access_Event) {
			ev := (^Kernel_Access_Event)(data)
			on_kernel_access_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Mapped_File_Write:
		if size >= size_of(Mapped_File_Write_Event) {
			ev := (^Mapped_File_Write_Event)(data)
			on_mapped_file_write_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Perf:
		if size >= size_of(Perf_Event) {
			ev := (^Perf_Event)(data)
			on_perf_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case .Uprobe:
		if size >= size_of(Uprobe_Event) {
			on_uprobe_event(d, (^Uprobe_Event)(data))
		}
	case .Bpf_Access:
		if size >= size_of(Bpf_Access_Event) {
			ev := (^Bpf_Access_Event)(data)
			on_bpf_access_event(d, ev, event_path(data, size, size_of(ev^), ev.actor.exe_path_len))
		}
	case:
		// Still printed, so that the sequence stays complete.
		emitf(
			d, 0,
			`{{"type":"event","seq":%d,"ts_boot_ns":%d,"kind":"unknown","kind_number":%d}}`,
			header.seq, header.ts_boot_ns, u32(header.kind),
		)
	}
	return 0
}

// The path that follows an event's struct of `fixed` bytes, `len` bytes long
// including its NUL; "" if there is none. It lasts as long as the event.
event_path :: proc(data: rawptr, size: c.size_t, fixed: int, len: i32) -> string {
	if len <= 1 || int(size) - fixed < int(len) {
		return ""
	}
	bytes := ([^]u8)(data)[fixed:][:len - 1]
	return string(bytes)
}

on_access_event :: proc(d: ^Daemon, ev: ^Access_Event, exe: string) {
	attach := ev.mode & PTRACE_MODE_ATTACH != 0

	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(
		&b,
		`{{"type":"event","seq":%d,"ts_boot_ns":%d,"kind":"access_check","access":"%s","mode":%d,` +
		`"session":%d,"target_tgid":%d,"actor_session":%d,`,
		ev.seq, ev.ts_boot_ns, "attach" if attach else "read", ev.mode,
		ev.target_session, ev.target_tgid, ev.actor_session,
	)
	finish_with_actor(d, ev.target_session, &b, &ev.actor)

	if attach {
		report_actor(d, &ev.actor, ev.target_session, exe)
	}
}

on_connect_event :: proc(d: ^Daemon, ev: ^Connect_Event, exe: string) {
	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "connect")
	fmt.sbprintf(
		&b,
		`"session":%d,"listener_tgid":%d,"actor_session":%d,"socket_type":"%s",`,
		ev.target_session, ev.listener_tgid, ev.actor_session, socket_type_name(ev.socket_type),
	)
	finish_with_actor(d, ev.target_session, &b, &ev.actor)

	report_actor(d, &ev.actor, ev.target_session, exe)
}

// A process of a session connected to a socket that a process outside it
// listens on. The record goes to that session only: which local services a
// game talks to is its own business. The listener is identified the way an
// actor is, so a receiver can tell a Wine server, and which one, from a
// display server or a sound server.
on_connect_out_event :: proc(d: ^Daemon, ev: ^Connect_Out_Event, listener_exe: string) {
	b := strings.builder_make(context.temp_allocator)
	begin_event(&b, &ev.header, "connect_out")
	fmt.sbprintf(
		&b,
		`"session":%d,"listener_tgid":%d,"listener_session":%d,"socket_type":"%s","listener_start_ns":%d,"listener_comm":`,
		ev.session, ev.listener.tgid, ev.listener_session, socket_type_name(ev.socket_type), ev.listener.start_ns,
	)
	write_json_string(&b, ev.listener.comm[:])
	strings.write_byte(&b, ',')
	finish_with_actor(d, ev.session, &b, &ev.actor)

	report_actor(d, &ev.listener, ev.session, listener_exe)
}

// The SOCK_* numbers of include/linux/net.h, which are the same on every
// architecture that has unix sockets as lac uses them.
socket_type_name :: proc(type: u32) -> string {
	switch type {
	case 1:
		return "stream"
	case 2:
		return "dgram"
	case 5:
		return "seqpacket"
	}
	return "other"
}

// Starts an event record; the fields of its kind follow.
begin_event :: proc(b: ^strings.Builder, header: ^Event_Header, kind: string) {
	fmt.sbprintf(b, `{{"type":"event","seq":%d,"ts_boot_ns":%d,"kind":"%s",`, header.seq, header.ts_boot_ns, kind)
}

// Ends an event record with who caused it, and emits it for `session`.
finish_with_actor :: proc(d: ^Daemon, session: u64, b: ^strings.Builder, actor: ^Actor) {
	fmt.sbprintf(
		b,
		`"actor_tgid":%d,"actor_pid":%d,"actor_uid":%d,"actor_start_ns":%d,"actor_comm":`,
		actor.tgid, actor.pid, actor.uid, actor.start_ns,
	)
	write_json_string(b, actor.comm[:])
	strings.write_byte(b, '}')
	emit(d, session, strings.to_string(b^))
}

on_map_event :: proc(d: ^Daemon, ev: ^Map_Event, path: string) {
	emitf(
		d, ev.session,
		`{{"type":"event","seq":%d,"ts_boot_ns":%d,"kind":"exec_map","session":%d,"tgid":%d,"pid":%d,` +
		`"via":"%s","anonymous":%v,"writable":%v,"suppressed":%d}}`,
		ev.seq, ev.ts_boot_ns, ev.session, ev.tgid, ev.pid,
		"mprotect" if .Mprotect in ev.flags else "mmap",
		.Anonymous in ev.flags, .Writable in ev.flags, ev.suppressed,
	)

	// Only events that the kernel rate-limits can have hidden others.
	rate_limited := ev.flags & {.Anonymous, .Mprotect} != {}
	p := track_process(d, ev.tgid, ev.session)
	if .Anonymous not_in ev.flags {
		record_mapped_file(p, ev, path)
	}
	schedule_snapshot(d, p, rate_limited)
}

print_process_event :: proc(d: ^Daemon, ev: ^Process_Event) {
	change := "unknown"
	switch ev.change {
	case .Fork:
		change = "fork"
	case .Exec:
		change = "exec"
	case .Exit:
		change = "exit"
	}
	emitf(
		d, ev.session,
		`{{"type":"event","seq":%d,"ts_boot_ns":%d,"kind":"process","session":%d,"change":"%s","tgid":%d,"parent_tgid":%d}}`,
		ev.seq, ev.ts_boot_ns, ev.session, change, ev.tgid, ev.parent_tgid,
	)
}
