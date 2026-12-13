// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Mirrors bpf/lac_event.h; change both together.

COMM_LEN :: 16
MODULE_NAME_LEN :: 56
PROG_NAME_LEN :: 16
PATH_LEN :: 4096 // PATH_MAX

Config :: struct {
	lacd_tgid:   u32,
	uprobe_type: u32,
}

Task_Record :: struct {
	session:               u64,
	last_map_event_ns:     u64,
	suppressed_map_events: u32,
	_:                     u32,
}

Event_Kind :: enum u32 {
	Access        = 1,
	Exec_Map      = 2,
	Process       = 3,
	Module        = 4,
	Bpf_Prog      = 5,
	Kernel_Access = 6,
	Perf          = 7,
	Module_Free   = 8,
	Connect       = 9,
	Mapped_File_Write = 10,
	Connect_Out       = 11,
	Uprobe            = 12,
	Bpf_Access        = 13,
}

Event_Header :: struct {
	ts_boot_ns: u64,
	seq:        u64,
	kind:       Event_Kind,
	_:          u32,
}

// struct lac_file_id: one state of one file, as the kernel side saw it.
File_Identity :: struct {
	ino:        u64,
	size:       u64,
	ctime_sec:  i64,
	ctime_nsec: u32,
	dev:        u32,
}

// The path of the actor's program follows the event's struct, exe_path_len
// bytes long including its NUL (see event_path).
Actor :: struct {
	start_ns:     u64,
	exe:          File_Identity,
	tgid:         u32,
	pid:          u32,
	ppid:         u32,
	uid:          u32,
	exe_path_len: i32,
	_:            u32,
	comm:         [COMM_LEN]u8,
}

Access_Event :: struct {
	using header:   Event_Header,
	target_session: u64,
	actor_session:  u64,
	mode:           u32,
	target_tgid:    u32,
	actor:          Actor,
}

Map_Flag :: enum u32 {
	Anonymous,
	Writable,
	Mprotect,
	Deleted,
	Memory,
}
Map_Flags :: bit_set[Map_Flag;u32]

// For a file, its path follows, path_len bytes long including its NUL.
Map_Event :: struct {
	using header: Event_Header,
	session:      u64,
	tgid:         u32,
	pid:          u32,
	flags:        Map_Flags,
	suppressed:   u32,
	file:         File_Identity,
	path_len:     i32,
	_:            u32,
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

Module_Flag :: enum u32 {
	From_File,
}
Module_Flags :: bit_set[Module_Flag;u32]

Module_Event :: struct {
	using header:    Event_Header,
	actor:           Actor,
	taints:          u64,
	file_ino:        u64,
	file_size:       u64,
	file_ctime_sec:  i64,
	flags:           Module_Flags,
	path_len:        i32,
	file_ctime_nsec: u32,
	_:               u32,
	name:            [MODULE_NAME_LEN]u8,
	path:            [PATH_LEN]u8,
}

Bpf_Prog_Event :: struct {
	using header: Event_Header,
	actor:        Actor,
	prog_type:    u32,
	attach_type:  u32,
	name:         [PROG_NAME_LEN]u8,
}

Kernel_Access :: enum u32 {
	Dev_Mem         = 1,
	Kcore           = 2,
	Msr             = 3,
	Ioport          = 4,
	Pci_Access      = 5,
	Kexec           = 6,
	Unsigned_Module = 7,
	Kprobes         = 8,
	Bpf_Read_Kernel = 9,
	Bpf_Write_User  = 10,
	Debugger_Read   = 11,
	Debugger_Write  = 12,
	Acpi_Tables     = 13,
	Mmiotrace       = 14,
}

Kernel_Access_Event :: struct {
	using header: Event_Header,
	actor:        Actor,
	access:       Kernel_Access,
	refused:      u32,
}

Perf_Flag :: enum u32 {
	Exclude_User,
	Aux,
}
Perf_Flags :: bit_set[Perf_Flag;u32]

Perf_Event :: struct {
	using header:   Event_Header,
	actor:          Actor,
	target_session: u64,
	actor_session:  u64,
	config:         u64,
	target_tgid:    u32,
	type:           u32,
	bp_type:        u32,
	cpu:            i32,
	sample_type:    u64,
	flags:          Perf_Flags,
	_:              u32,
}

Connect_Event :: struct {
	using header:   Event_Header,
	actor:          Actor,
	target_session: u64,
	actor_session:  u64,
	listener_tgid:  u32,
	socket_type:    u32,
}

Connect_Out_Event :: struct {
	using header:     Event_Header,
	actor:            Actor,
	listener:         Actor,
	session:          u64,
	listener_session: u64,
	socket_type:      u32,
	_:                u32,
}

Uprobe_Event :: struct {
	using header:  Event_Header,
	actor:         Actor,
	actor_session: u64,
	ino:           u64,
	offset:        u64,
	dev:           u32,
	_:             u32,
}

Module_Free_Event :: struct {
	using header: Event_Header,
	actor:        Actor,
	name:         [MODULE_NAME_LEN]u8,
}

// enum lac_bpf_object
Bpf_Object_Kind :: enum u32 {
	Map  = 1,
	Prog = 2,
	Link = 3,
}

// struct lac_own_object: one of lac's own eBPF objects, as lacd lists them
// for the kernel side in the `own_objects` map.
Own_Object :: struct {
	kind: Bpf_Object_Kind,
	id:   u32,
}

// enum lac_bpf_access
Bpf_Access :: enum u32 {
	Open  = 1,
	Read  = 2,
	Write = 3,
	Mmap  = 4,
	Pin   = 5,
	Info  = 6,
	Bind  = 7,
}

Bpf_Access_Event :: struct {
	using header: Event_Header,
	actor:        Actor,
	object:       Bpf_Object_Kind,
	id:           u32,
	access:       Bpf_Access,
	writable:     u32,
}

FILE_SESSIONS :: 8

File_Change :: enum u32 {
	Open                  = 1,
	Write                 = 2,
	Truncate              = 3,
	Shared_Mapping        = 4,
	Shared_Mapping_Before = 5,
}

Mapped_File_Write_Event :: struct {
	using header:  Event_Header,
	file:          File_Identity,
	sessions:      [FILE_SESSIONS]u64,
	overflow:      u32,
	change:        File_Change,
	actor_session: u64,
	actor:         Actor,
}

// Indexes into the `counters` map.
Counter :: enum u32 {
	Dropped             = 0,
	Ptrace_Access_Check = 1,
	Mmap_File           = 2,
	File_Mprotect       = 3,
	Perf_Event_Alloc    = 4,
	Bpf_Prog_Load       = 5,
}

// struct lac_task_record: one process, from the lac_dump_tasks iterator.
Listed_Task :: struct {
	start_ns: u64,
	session:  u64,
	tgid:     u32,
	_:        u32,
}

// struct lac_open_perf_record: one open performance event, from the
// lac_dump_perf_events iterator.
Open_Perf_Record :: struct {
	holder:      Actor,
	config:      u64,
	sample_type: u64,
	type:        u32,
	bp_type:     u32,
	cpu:         i32,
	flags:       Perf_Flags,
}

// struct lac_prog_record: one program, from the lac_dump_bpf_progs iterator.
Listed_Prog :: struct {
	load_time_ns: u64,
	id:           u32,
	prog_type:    u32,
	attach_type:  u32,
	uid:          u32,
	name:         [PROG_NAME_LEN]u8,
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
#assert(size_of(File_Identity) == 32)
#assert(size_of(Actor) == 80)
#assert(size_of(Access_Event) == 128)
#assert(size_of(Map_Event) == 88)
#assert(size_of(Process_Event) == 48)
#assert(size_of(Module_Event) == 4304)
#assert(size_of(Bpf_Prog_Event) == 128)
#assert(size_of(Kernel_Access_Event) == 112)
#assert(size_of(Perf_Event) == 160)
#assert(size_of(Connect_Event) == 128)
#assert(size_of(Connect_Out_Event) == 208)
#assert(size_of(Uprobe_Event) == 136)
#assert(size_of(Module_Free_Event) == 160)
#assert(size_of(Mapped_File_Write_Event) == 216)
#assert(size_of(Own_Object) == 8)
#assert(size_of(Bpf_Access_Event) == 120)
#assert(size_of(Listed_Task) == 24)
#assert(size_of(Open_Perf_Record) == 112)
#assert(size_of(Listed_Prog) == 40)
#assert(size_of(Vma_Record) == 32)

// struct lac_module_record: one module, from the lac_dump_modules iterator.
Listed_Module :: struct {
	name: [MODULE_NAME_LEN]u8,
}

#assert(size_of(Listed_Module) == 56)

// lacd is itself the first session, so that what is done to it is reported
// like what is done to a game. Games are numbered from 2.
LACD_SESSION :: 1

// From include/linux/ptrace.h.
PTRACE_MODE_ATTACH :: 0x02
