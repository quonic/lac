// SPDX-License-Identifier: AGPL-3.0-or-later

// The GNU build ID of a kernel module: a hash the linker puts into the module
// file, which the kernel keeps when it loads the module and shows under
// /sys/module/<name>/notes. The same ID in a file and in a loaded module says
// that the module was loaded from that file, or from one built the same.
//
// Module files are ELF, often compressed with xz, zstd or gzip, as the
// kernel's build installs them.
package buildid

import "core:c"
import "core:compress"
import "core:compress/deflate"
import "core:compress/xz"
import "core:encoding/endian"

foreign import zstd "system:zstd"

// The longest build ID kept. Linkers write 20 bytes (SHA-1) by default.
MAX_SIZE :: 64

// Module files are not larger than this uncompressed.
MAX_ELF_SIZE :: 1 << 30

Id :: struct {
	bytes: [MAX_SIZE]u8,
	len:   int,
}

NT_GNU_BUILD_ID :: 3
SHT_NOTE :: 7

// The build ID in an ELF note section, such as the kernel shows under
// /sys/module/<name>/notes/.note.gnu.build-id.
from_notes :: proc(notes: []u8) -> (id: Id, ok: bool) {
	rest := notes
	for len(rest) >= 12 {
		name_size := int(endian.unchecked_get_u32le(rest[0:]))
		desc_size := int(endian.unchecked_get_u32le(rest[4:]))
		type := endian.unchecked_get_u32le(rest[8:])
		name_end := 12 + align4(name_size)
		desc_end := name_end + align4(desc_size)
		if name_size < 0 || desc_size < 0 || name_end < 12 || desc_end < name_end || desc_end > len(rest) {
			return
		}
		if type == NT_GNU_BUILD_ID && name_size == 4 && string(rest[12:16]) == "GNU\x00" {
			if desc_size == 0 || desc_size > MAX_SIZE {
				return
			}
			copy(id.bytes[:], rest[name_end:name_end + desc_size])
			id.len = desc_size
			return id, true
		}
		rest = rest[desc_end:]
	}
	return
}

@(private)
align4 :: proc(n: int) -> int {
	return (n + 3) &~ 3
}

// The build ID in an ELF file of 64 bits, little-endian, as modules are on
// the machines LAC runs on.
from_elf :: proc(elf: []u8) -> (id: Id, ok: bool) {
	if len(elf) < 64 || string(elf[:4]) != "\x7fELF" || elf[4] != 2 || elf[5] != 1 {
		return
	}
	section_offset := endian.unchecked_get_u64le(elf[0x28:])
	entry_size := u64(endian.unchecked_get_u16le(elf[0x3a:]))
	count := u64(endian.unchecked_get_u16le(elf[0x3c:]))
	if entry_size < 64 || section_offset > u64(len(elf)) || count > (u64(len(elf)) - section_offset) / entry_size {
		return
	}
	for i in 0 ..< count {
		header := elf[section_offset + i * entry_size:]
		if endian.unchecked_get_u32le(header[4:]) != SHT_NOTE {
			continue
		}
		offset := endian.unchecked_get_u64le(header[0x18:])
		size := endian.unchecked_get_u64le(header[0x20:])
		if offset > u64(len(elf)) || size > u64(len(elf)) - offset {
			continue
		}
		if found, has := from_notes(elf[offset:offset + size]); has {
			return found, true
		}
	}
	return
}

Format :: enum {
	Unknown,
	Elf,
	Xz,
	Zstd,
	Gzip,
}

format_of :: proc(data: []u8) -> Format {
	switch {
	case len(data) >= 4 && string(data[:4]) == "\x7fELF":
		return .Elf
	case len(data) >= 6 && string(data[:6]) == "\xfd7zXZ\x00":
		return .Xz
	case len(data) >= 4 && string(data[:4]) == "\x28\xb5\x2f\xfd":
		return .Zstd
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return .Gzip
	}
	return .Unknown
}

// The build ID in a module file as it is on disk, compressed or not.
from_file :: proc(data: []u8) -> (id: Id, ok: bool) {
	format := format_of(data)
	if format == .Elf {
		return from_elf(data)
	}
	elf, decompressed := decompress(data, format)
	defer delete(elf)
	if !decompressed {
		return
	}
	return from_elf(elf)
}

@(private)
decompress :: proc(data: []u8, format: Format) -> (elf: []u8, ok: bool) {
	options := compress.Options{max_output_size = MAX_ELF_SIZE}
	output: [dynamic]u8
	switch format {
	case .Unknown, .Elf:
	case .Xz:
		if xz.decompress(&output, data, options = options) != nil {
			delete(output)
			return
		}
		return output[:], true
	case .Gzip:
		if deflate.decompress_gzip(&output, data, options = options) != nil {
			delete(output)
			return
		}
		return output[:], true
	case .Zstd:
		size := ZSTD_getFrameContentSize(raw_data(data), c.size_t(len(data)))
		// Also what it returns for an unknown size or an error.
		if size > MAX_ELF_SIZE {
			return
		}
		elf = make([]u8, int(size))
		got := ZSTD_decompress(raw_data(elf), c.size_t(len(elf)), raw_data(data), c.size_t(len(data)))
		if ZSTD_isError(got) != 0 || got != c.size_t(size) {
			delete(elf)
			return nil, false
		}
		return elf, true
	}
	return
}

@(default_calling_convention = "c")
foreign zstd {
	ZSTD_getFrameContentSize :: proc(src: rawptr, src_size: c.size_t) -> c.ulonglong ---
	ZSTD_decompress :: proc(dst: rawptr, dst_capacity: c.size_t, src: rawptr, src_size: c.size_t) -> c.size_t ---
	ZSTD_isError :: proc(code: c.size_t) -> c.uint ---
}
