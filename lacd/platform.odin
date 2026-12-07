// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// The platform record: what this machine says about its boot chain. All of
// it is readable by an ordinary user, so none of it comes from eBPF, and
// none of it is proof: it is self-reported until a TPM quote backs it. lacd
// states the facts; which combinations to trust is the receiver's decision.

import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"

EFIVARS :: "/sys/firmware/efi/efivars/"
EFI_GLOBAL :: "-8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY_DATABASE :: "-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
SHIM_LOCK :: "-605dab50-e046-4300-abb6-3dd810dd8b23"

// efivarfs puts the variable's attributes in front of its value.
EFI_ATTRIBUTES_SIZE :: 4

// Signature type GUIDs, in the byte order they have on disk.
EFI_CERT_X509 :: [16]u8{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}
EFI_CERT_SHA256 :: [16]u8{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}

// The record. A value the machine does not expose is null.
platform_record :: proc() -> string {
	b := strings.builder_make(context.temp_allocator)

	strings.write_string(&b, `{"type":"platform","secure_boot":`)
	write_efi_flag(&b, "SecureBoot" + EFI_GLOBAL)
	strings.write_string(&b, `,"setup_mode":`)
	write_efi_flag(&b, "SetupMode" + EFI_GLOBAL)

	strings.write_string(&b, `,"lockdown":`)
	write_lockdown(&b)
	strings.write_string(&b, `,"tainted":`)
	write_number(&b, "/proc/sys/kernel/tainted")
	strings.write_string(&b, `,"tainted_modules":`)
	write_tainted_modules(&b)
	strings.write_string(&b, `,"tpm_version":`)
	write_number(&b, "/sys/class/tpm/tpm0/tpm_version_major")
	strings.write_string(&b, `,"iommu":`)
	write_iommu(&b)

	// Keys the firmware trusts to start a boot loader, and keys the shim
	// boot loader trusts on top of those, which the machine's owner can add
	// to.
	strings.write_string(&b, `,"db":`)
	write_signature_lists(&b, "db" + EFI_IMAGE_SECURITY_DATABASE)
	strings.write_string(&b, `,"mok":`)
	write_signature_lists(&b, "MokListRT" + SHIM_LOCK)

	strings.write_string(&b, "}")
	return strings.to_string(b)
}

read_efi_variable :: proc(name: string) -> (value: []u8, ok: bool) {
	path := strings.concatenate({EFIVARS, name}, context.temp_allocator)
	data, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil || len(data) < EFI_ATTRIBUTES_SIZE {
		return nil, false
	}
	return data[EFI_ATTRIBUTES_SIZE:], true
}

write_efi_flag :: proc(b: ^strings.Builder, name: string) {
	value, ok := read_efi_variable(name)
	switch {
	case !ok || len(value) != 1:
		strings.write_string(b, "null")
	case value[0] != 0:
		strings.write_string(b, "true")
	case:
		strings.write_string(b, "false")
	}
}

// The kernel lists every mode and brackets the active one:
// "none [integrity] confidentiality".
write_lockdown :: proc(b: ^strings.Builder) {
	data, err := os.read_entire_file("/sys/kernel/security/lockdown", context.temp_allocator)
	text := string(data)
	start := strings.index_byte(text, '[')
	end := strings.index_byte(text, ']')
	if err != nil || start < 0 || end < start {
		strings.write_string(b, "null")
		return
	}
	mode := text[start + 1:end]
	for ch in transmute([]u8)mode {
		if ch < 'a' || ch > 'z' {
			strings.write_string(b, "null")
			return
		}
	}
	fmt.sbprintf(b, `"%s"`, mode)
}

write_number :: proc(b: ^strings.Builder, path: string) {
	data, err := os.read_entire_file(path, context.temp_allocator)
	value, ok := strconv.parse_u64_of_base(strings.trim_space(string(data)), 10)
	if err != nil || !ok {
		strings.write_string(b, "null")
		return
	}
	fmt.sbprintf(b, "%d", value)
}

// Writes the loaded modules that carry taint flags, as a JSON array of
// {"name":...,"taint":...}. The flags are letters: O for a module built
// outside the kernel tree, E for an unsigned one, P for a proprietary one.
// This covers modules loaded before lacd started, which it saw no event for.
write_tainted_modules :: proc(b: ^strings.Builder) {
	modules, err := os.read_all_directory_by_path("/sys/module", context.temp_allocator)
	if err != nil {
		strings.write_string(b, "null")
		return
	}
	strings.write_byte(b, '[')
	first := true
	for module in modules {
		// Parts built into the kernel are listed too, without this file.
		path := strings.concatenate({"/sys/module/", module.name, "/taint"}, context.temp_allocator)
		data, read_err := os.read_entire_file(path, context.temp_allocator)
		taint := strings.trim_space(string(data))
		if read_err != nil || taint == "" {
			continue
		}
		if !first {
			strings.write_byte(b, ',')
		}
		first = false
		strings.write_string(b, `{"name":`)
		write_json_string(b, transmute([]u8)module.name)
		strings.write_string(b, `,"taint":`)
		write_json_string(b, transmute([]u8)taint)
		strings.write_byte(b, '}')
	}
	strings.write_byte(b, ']')
}

// Writes the entries of a variable holding EFI_SIGNATURE_LISTs as a JSON
// array of strings:
//
//   "x509:<SHA-256 of the certificate>"
//   "sha256:<the hash itself>"            one specific allowed binary
//   "other:<signature type GUID bytes>"
//   "malformed"                           the data ended mid-list
write_signature_lists :: proc(b: ^strings.Builder, name: string) {
	LIST_HEADER_SIZE :: 28
	OWNER_SIZE :: 16

	data, ok := read_efi_variable(name)
	if !ok {
		strings.write_string(b, "null")
		return
	}

	strings.write_byte(b, '[')
	first := true
	for len(data) > 0 {
		if len(data) < LIST_HEADER_SIZE {
			write_entry(b, &first, "malformed", nil)
			break
		}
		signature_type: [16]u8
		copy(signature_type[:], data[:16])
		list_size := int(read_u32le(data[16:]))
		header_size := int(read_u32le(data[20:]))
		signature_size := int(read_u32le(data[24:]))
		if list_size < LIST_HEADER_SIZE || list_size > len(data) ||
		   header_size > list_size - LIST_HEADER_SIZE || signature_size <= OWNER_SIZE {
			write_entry(b, &first, "malformed", nil)
			break
		}

		entries := data[LIST_HEADER_SIZE + header_size:list_size]
		for len(entries) >= signature_size {
			signature := entries[OWNER_SIZE:signature_size]
			switch signature_type {
			case EFI_CERT_X509:
				digest: [32]u8
				hash.hash_bytes_to_buffer(.SHA256, signature, digest[:])
				write_entry(b, &first, "x509:", digest[:])
			case EFI_CERT_SHA256:
				write_entry(b, &first, "sha256:", signature)
			case:
				write_entry(b, &first, "other:", signature_type[:])
			}
			entries = entries[signature_size:]
		}
		data = data[list_size:]
	}
	strings.write_byte(b, ']')
}

write_entry :: proc(b: ^strings.Builder, first: ^bool, label: string, bytes: []u8) {
	if !first^ {
		strings.write_byte(b, ',')
	}
	first^ = false
	fmt.sbprintf(b, `"%s%s"`, label, string(hex.encode(bytes, context.temp_allocator)))
}

read_u32le :: proc(bytes: []u8) -> u32 {
	return u32(bytes[0]) | u32(bytes[1]) << 8 | u32(bytes[2]) << 16 | u32(bytes[3]) << 24
}
