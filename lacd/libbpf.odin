// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The part of libbpf's API that lacd uses. libbpf is linked statically from
// the pinned copy in third_party/libbpf.

import "core:c"

foreign import libbpf {
	"../build/libbpf/libbpf.a",
	"system:elf",
	"system:z",
}

Bpf_Object :: struct {}
Bpf_Program :: struct {}
Bpf_Link :: struct {}
Ring_Buffer :: struct {}

// Leading fields of `struct bpf_object_open_opts`. libbpf accepts a shorter
// struct as long as `sz` says how long it is.
Bpf_Object_Open_Opts :: struct {
	sz:          c.size_t,
	object_name: cstring,
}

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
	bpf_object__find_map_fd_by_name :: proc(obj: ^Bpf_Object, name: cstring) -> c.int ---

	bpf_program__name :: proc(prog: ^Bpf_Program) -> cstring ---
	bpf_program__attach :: proc(prog: ^Bpf_Program) -> ^Bpf_Link ---

	bpf_map_update_elem :: proc(fd: c.int, key: rawptr, value: rawptr, flags: u64) -> c.int ---
	bpf_map_lookup_elem :: proc(fd: c.int, key: rawptr, value: rawptr) -> c.int ---

	ring_buffer__new :: proc(map_fd: c.int, sample_cb: Ring_Buffer_Sample_Fn, ctx: rawptr, opts: rawptr) -> ^Ring_Buffer ---
	ring_buffer__epoll_fd :: proc(rb: ^Ring_Buffer) -> c.int ---
	ring_buffer__consume :: proc(rb: ^Ring_Buffer) -> c.int ---
}
