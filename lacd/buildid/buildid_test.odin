// SPDX-License-Identifier: AGPL-3.0-or-later
package buildid

import "core:c"
import "core:compress/deflate"
import "core:compress/xz"
import "core:testing"

foreign import zstd "system:zstd"

@(default_calling_convention = "c")
foreign zstd {
	ZSTD_compressBound :: proc(src_size: c.size_t) -> c.size_t ---
	ZSTD_compress :: proc(dst: rawptr, dst_capacity: c.size_t, src: rawptr, src_size: c.size_t, level: c.int) -> c.size_t ---
}

ID :: [20]u8{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// A note section with an unrelated note first, then the build ID.
notes :: proc() -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	put32 :: proc(b: ^[dynamic]u8, v: u32) {
		append(b, u8(v), u8(v >> 8), u8(v >> 16), u8(v >> 24))
	}
	put32(&b, 6)
	put32(&b, 4)
	put32(&b, 1)
	append(&b, ..transmute([]u8)string("Linux\x00\x00\x00"))
	append(&b, 1, 2, 3, 4)
	put32(&b, 4)
	put32(&b, 20)
	put32(&b, NT_GNU_BUILD_ID)
	append(&b, ..transmute([]u8)string("GNU\x00"))
	id := ID
	append(&b, ..id[:])
	return b[:]
}

// The smallest ELF file that holds a note section: a header, the notes, and
// two section headers, the first empty as ELF requires.
elf :: proc() -> []u8 {
	n := notes()
	e := make([]u8, 64 + len(n) + 2 * 64, context.temp_allocator)
	copy(e, "\x7fELF\x02\x01\x01")
	section_offset := 64 + len(n)
	for i in 0 ..< 8 {
		e[0x28 + i] = u8(section_offset >> uint(8 * i))
	}
	e[0x3a] = 64
	e[0x3c] = 2
	copy(e[64:], n)
	header := e[section_offset + 64:]
	header[4] = SHT_NOTE
	header[0x18] = 64
	header[0x20] = u8(len(n))
	return e
}

expect_id :: proc(t: ^testing.T, id: Id, ok: bool, loc := #caller_location) {
	id := id
	want := ID
	testing.expect(t, ok, loc = loc)
	testing.expect_value(t, id.len, len(want), loc = loc)
	testing.expect(t, string(id.bytes[:id.len]) == string(want[:]), loc = loc)
}

@(test)
a_build_id_is_found_among_notes :: proc(t: ^testing.T) {
	id, ok := from_notes(notes())
	expect_id(t, id, ok)
}

@(test)
notes_without_one_have_none :: proc(t: ^testing.T) {
	_, ok := from_notes(notes()[:24])
	testing.expect(t, !ok)
	_, ok = from_notes(notes()[:40])
	testing.expect(t, !ok)
}

@(test)
a_build_id_is_found_in_an_elf_file :: proc(t: ^testing.T) {
	id, ok := from_file(elf())
	expect_id(t, id, ok)
}

@(test)
a_cut_off_elf_file_has_none :: proc(t: ^testing.T) {
	e := elf()
	_, ok := from_file(e[:len(e) - 1])
	testing.expect(t, !ok)
}

@(test)
a_build_id_is_found_in_a_compressed_module :: proc(t: ^testing.T) {
	plain := elf()

	packed: [dynamic]u8
	defer delete(packed)
	testing.expect(t, xz.compress(&packed, plain) == nil)
	testing.expect_value(t, format_of(packed[:]), Format.Xz)
	id, ok := from_file(packed[:])
	expect_id(t, id, ok)

	clear(&packed)
	testing.expect(t, deflate.compress_gzip(&packed, plain) == nil)
	testing.expect_value(t, format_of(packed[:]), Format.Gzip)
	id, ok = from_file(packed[:])
	expect_id(t, id, ok)

	resize(&packed, int(ZSTD_compressBound(c.size_t(len(plain)))))
	n := ZSTD_compress(raw_data(packed), c.size_t(len(packed)), raw_data(plain), c.size_t(len(plain)), 3)
	testing.expect(t, ZSTD_isError(n) == 0)
	testing.expect_value(t, format_of(packed[:n]), Format.Zstd)
	id, ok = from_file(packed[:n])
	expect_id(t, id, ok)
}

@(test)
garbage_has_none :: proc(t: ^testing.T) {
	_, ok := from_file(transmute([]u8)string("\xfd7zXZ\x00 not really"))
	testing.expect(t, !ok)
	_, ok = from_file(transmute([]u8)string("\x28\xb5\x2f\xfd not really"))
	testing.expect(t, !ok)
}
