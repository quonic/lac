// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Mirrors bpf/lac_event.h; change both together.

COMM_LEN :: 16

Config :: struct {
	lacd_tgid: u32,
}

Task_Record :: struct {
	session:               u64,
	last_map_event_ns:     u64,
	suppressed_map_events: u32,
	_:                     u32,
}

Event_Kind :: enum u32 {
	Access   = 1,
	Exec_Map = 2,
	Process  = 3,
}

Event_Header :: struct {
	ts_boot_ns: u64,
	seq:        u64,
	kind:       Event_Kind,
	_:          u32,
}

Access_Event :: struct {
	using header:   Event_Header,
	target_session: u64,
	actor_session:  u64,
	actor_start_ns: u64,
	actor_exe_ino:  u64,
	actor_exe_dev:  u32,
	mode:           u32,
	actor_tgid:     u32,
	actor_pid:      u32,
	actor_ppid:     u32,
	actor_uid:      u32,
	target_tgid:    u32,
	_:              u32,
	actor_comm:     [COMM_LEN]u8,
}

Map_Flag :: enum u32 {
	Anonymous,
	Writable,
	Mprotect,
}
Map_Flags :: bit_set[Map_Flag;u32]

Map_Event :: struct {
	using header: Event_Header,
	session:      u64,
	tgid:         u32,
	pid:          u32,
	flags:        Map_Flags,
	suppressed:   u32,
}

Process_Change :: enum u32 {
	Fork = 1,
	Exec = 2,
	Exit = 3,
}

Process_Event :: struct {
	using header: Event_Header,
	session:      u64,
	change:       Process_Change,
	tgid:         u32,
	parent_tgid:  u32,
	_:            u32,
}

Vma_Flag :: enum u32 {
	Writable,
	File,
	Deleted,
	Memory,
}
Vma_Flags :: bit_set[Vma_Flag;u32]

Vma_Record :: struct {
	start: u64,
	end:   u64,
	ino:   u64,
	dev:   u32,
	flags: Vma_Flags,
}

#assert(size_of(Task_Record) == 24)
#assert(size_of(Event_Header) == 24)
#assert(size_of(Access_Event) == 104)
#assert(size_of(Map_Event) == 48)
#assert(size_of(Process_Event) == 48)
#assert(size_of(Vma_Record) == 32)

// From include/linux/ptrace.h.
PTRACE_MODE_ATTACH :: 0x02
