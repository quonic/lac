// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// The firmware's lists of keys and hashes, the variables Secure Boot goes by
// (PK, KEK, db, dbx) and the ones shim adds (MokList). lacd reads them for
// the platform record, and the TPM event log carries them as measured at
// boot; both are written the same way, so that a receiver can compare.

import "core:crypto/hash"
import "core:strings"

// Signature type GUIDs, in the byte order they have on disk.
EFI_CERT_X509 :: [16]u8{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}
EFI_CERT_SHA256 :: [16]u8{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}

// The entries of a variable holding EFI_SIGNATURE_LISTs:
//
//   "x509:<SHA-256 of the certificate>"
//   "sha256:<the hash itself>"            one specific allowed binary
//   "other:<signature type GUID bytes>"
//   "malformed"                           the data ended mid-list
signature_list_entries :: proc(data: []u8, allocator := context.allocator) -> []string {
	LIST_HEADER_SIZE :: 28
	OWNER_SIZE :: 16

	data := data
	entries := make([dynamic]string, allocator)
	for len(data) > 0 {
		if len(data) < LIST_HEADER_SIZE {
			append(&entries, "malformed")
			break
		}
		signature_type: [16]u8
		copy(signature_type[:], data[:16])
		list_size := int(read_u32le(data[16:]))
		header_size := int(read_u32le(data[20:]))
		signature_size := int(read_u32le(data[24:]))
		if list_size < LIST_HEADER_SIZE || list_size > len(data) ||
		   header_size > list_size - LIST_HEADER_SIZE || signature_size <= OWNER_SIZE {
			append(&entries, "malformed")
			break
		}

		signatures := data[LIST_HEADER_SIZE + header_size:list_size]
		for len(signatures) >= signature_size {
			signature := signatures[OWNER_SIZE:signature_size]
			switch signature_type {
			case EFI_CERT_X509:
				append(&entries, certificate_name(signature, allocator))
			case EFI_CERT_SHA256:
				append(&entries, strings.concatenate({"sha256:", to_hex(signature)}, allocator))
			case:
				append(&entries, strings.concatenate({"other:", to_hex(signature_type[:])}, allocator))
			}
			signatures = signatures[signature_size:]
		}
		data = data[list_size:]
	}
	return entries[:]
}

// efivarfs puts a variable's attributes in front of its value.
EFI_ATTRIBUTES_SIZE :: 4

// Joins the parts of a variable that shim splits across several when it is
// too large for one (MokListRT, MokListRT1, MokListRT2, ...), each part as
// efivarfs gives it: its attributes, then its value. Each part holds whole
// EFI_SIGNATURE_LISTs, so the values are concatenated as they are. With no
// parts there is no variable; a part too short to hold its attributes ends
// the list.
join_efi_variable_parts :: proc(parts: [][]u8, allocator := context.allocator) -> (value: []u8, ok: bool) {
	if len(parts) == 0 || len(parts[0]) < EFI_ATTRIBUTES_SIZE {
		return nil, false
	}
	joined := make([dynamic]u8, allocator)
	for part in parts {
		if len(part) < EFI_ATTRIBUTES_SIZE {
			break
		}
		append(&joined, ..part[EFI_ATTRIBUTES_SIZE:])
	}
	return joined[:], true
}

// How a certificate is named: "x509:" and the SHA-256 of its DER encoding.
certificate_name :: proc(der: []u8, allocator := context.allocator) -> string {
	digest: Digest
	hash.hash_bytes_to_buffer(.SHA256, der, digest[:])
	return strings.concatenate({"x509:", to_hex(digest[:])}, allocator)
}

read_u16le :: proc(bytes: []u8) -> u16 {
	return u16(bytes[0]) | u16(bytes[1]) << 8
}

read_u32le :: proc(bytes: []u8) -> u32 {
	return u32(bytes[0]) | u32(bytes[1]) << 8 | u32(bytes[2]) << 16 | u32(bytes[3]) << 24
}

read_u64le :: proc(bytes: []u8) -> u64 {
	return u64(read_u32le(bytes)) | u64(read_u32le(bytes[4:])) << 32
}

// Writes `text` as a JSON string. Names and paths are chosen freely by
// whoever made them, so they are treated as untrusted bytes: anything
// outside printable ASCII becomes \u00XX. Stops at the first NUL.
write_json_string :: proc(b: ^strings.Builder, text: []u8) {
	digits := "0123456789abcdef"

	strings.write_byte(b, '"')
	for ch in text {
		if ch == 0 {
			break
		}
		if ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\' {
			strings.write_string(b, "\\u00")
			strings.write_byte(b, digits[ch >> 4])
			strings.write_byte(b, digits[ch & 0xf])
		} else {
			strings.write_byte(b, ch)
		}
	}
	strings.write_byte(b, '"')
}

// Writes a list of strings as a JSON array, or null for nil.
write_json_strings :: proc(b: ^strings.Builder, values: []string, present := true) {
	if !present {
		strings.write_string(b, "null")
		return
	}
	strings.write_byte(b, '[')
	for value, i in values {
		if i > 0 {
			strings.write_byte(b, ',')
		}
		write_json_string(b, transmute([]u8)value)
	}
	strings.write_byte(b, ']')
}
