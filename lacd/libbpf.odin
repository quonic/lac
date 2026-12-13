// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The part of libbpf's API that lacd uses. libbpf is linked statically from
// the pinned copy in third_party/libbpf, or with -define:LAC_SYSTEM_LIBBPF=true
// ("make LIBBPF=system") the distribution's shared library is.

import "core:c"

when #config(LAC_SYSTEM_LIBBPF, false) {
	foreign import libbpf "system:bpf"
} else {
	foreign import libbpf {
		"../build/libbpf/libbpf.a",
		"system:elf",
		"system:z",
	}
}

Bpf_Object :: struct {}
Bpf_Map :: struct {}
Bpf_Program :: struct {}
Bpf_Link :: struct {}
Ring_Buffer :: struct {}

// Leading fields of `struct bpf_object_open_opts`. libbpf accepts a shorter
// struct as long as `sz` says how long it is.
Bpf_Object_Open_Opts :: struct {
	sz:          c.size_t,
	object_name: cstring,
}

// The `task` member of `union bpf_iter_link_info`, padded to the size of the
// union. Exactly one field is set; it selects which tasks an iterator visits.
Bpf_Iter_Task_Info :: struct {
	tid:    u32,
	pid:    u32,
	pid_fd: u32,
	_:      u32,
}

Bpf_Iter_Attach_Opts :: struct {
	sz:            c.size_t,
	link_info:     ^Bpf_Iter_Task_Info,
	link_info_len: u32,
}

// The start of `struct bpf_prog_info`, `struct bpf_map_info` and `struct
// bpf_link_info`, which all begin with a type and an id; only a link has
// `prog_id`. The kernel fills in as much as it has and accepts a longer
// struct if the rest is zero.
Bpf_Info :: struct {
	type:    u32,
	id:      u32,
	prog_id: u32,
	_:       [500]u8,
}

BPF_PROG_TYPE_SOCKET_FILTER :: 1
// enum bpf_attach_type
BPF_TRACE_FENTRY :: 24
BPF_TRACE_FEXIT :: 25

Ring_Buffer_Sample_Fn :: #type proc "c" (ctx: rawptr, data: rawptr, size: c.size_t) -> c.int

BPF_ANY :: 0
BPF_NOEXIST :: 1

@(default_calling_convention = "c")
foreign libbpf {
	// Pointer-returning calls return nil and set errno on failure;
	// int-returning calls return a negative errno.
	bpf_object__open_mem :: proc(obj_buf: rawptr, obj_buf_sz: c.size_t, opts: ^Bpf_Object_Open_Opts) -> ^Bpf_Object ---
	bpf_object__load :: proc(obj: ^Bpf_Object) -> c.int ---
	bpf_object__close :: proc(obj: ^Bpf_Object) ---
	bpf_object__next_program :: proc(obj: ^Bpf_Object, prev: ^Bpf_Program) -> ^Bpf_Program ---
	bpf_object__find_program_by_name :: proc(obj: ^Bpf_Object, name: cstring) -> ^Bpf_Program ---
	bpf_object__find_map_fd_by_name :: proc(obj: ^Bpf_Object, name: cstring) -> c.int ---
	bpf_object__next_map :: proc(obj: ^Bpf_Object, prev: ^Bpf_Map) -> ^Bpf_Map ---

	bpf_map__name :: proc(m: ^Bpf_Map) -> cstring ---
	bpf_map__fd :: proc(m: ^Bpf_Map) -> c.int ---
	bpf_map_get_info_by_fd :: proc(map_fd: c.int, info: ^Bpf_Info, info_len: ^u32) -> c.int ---

	bpf_program__name :: proc(prog: ^Bpf_Program) -> cstring ---
	bpf_program__autoload :: proc(prog: ^Bpf_Program) -> bool ---
	bpf_program__set_autoload :: proc(prog: ^Bpf_Program, autoload: bool) -> c.int ---
	libbpf_find_vmlinux_btf_id :: proc(name: cstring, attach_type: c.int) -> c.int ---
	bpf_program__fd :: proc(prog: ^Bpf_Program) -> c.int ---
	bpf_prog_get_info_by_fd :: proc(prog_fd: c.int, info: ^Bpf_Info, info_len: ^u32) -> c.int ---
	bpf_link_get_info_by_fd :: proc(link_fd: c.int, info: ^Bpf_Info, info_len: ^u32) -> c.int ---
	bpf_prog_load :: proc(prog_type: c.int, name: cstring, license: cstring, insns: rawptr, insn_cnt: c.size_t, opts: rawptr) -> c.int ---
	bpf_program__attach :: proc(prog: ^Bpf_Program) -> ^Bpf_Link ---
	bpf_program__attach_iter :: proc(prog: ^Bpf_Program, opts: ^Bpf_Iter_Attach_Opts) -> ^Bpf_Link ---

	bpf_link__fd :: proc(link: ^Bpf_Link) -> c.int ---
	bpf_link__destroy :: proc(link: ^Bpf_Link) -> c.int ---
	bpf_iter_create :: proc(link_fd: c.int) -> c.int ---

	bpf_map_update_elem :: proc(fd: c.int, key: rawptr, value: rawptr, flags: u64) -> c.int ---
	bpf_map_lookup_elem :: proc(fd: c.int, key: rawptr, value: rawptr) -> c.int ---

	ring_buffer__new :: proc(map_fd: c.int, sample_cb: Ring_Buffer_Sample_Fn, ctx: rawptr, opts: rawptr) -> ^Ring_Buffer ---
	ring_buffer__epoll_fd :: proc(rb: ^Ring_Buffer) -> c.int ---
	ring_buffer__consume :: proc(rb: ^Ring_Buffer) -> c.int ---
}
