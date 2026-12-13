// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// The certificates lacd sends apart from the attestation: those in the
// TPM's chain indices, and the EK certificates and certificates of their
// chain the machine keeps outside the TPM (lac-ek-fetch). There can be many
// of them, more than fit in one reply, so a receiver fetches each list in
// pieces, as it does an event log, and lac-verify puts them back together.
//
// Nothing vouches for them, any more than when they were in the attestation:
// the quote does not cover them. They count for what check_ek makes of them,
// an EK certificate only if it is for one of the TPM's keys and chains to a
// maker's root, a further certificate only as a link of such a chain. So a
// receiver loses nothing by their being apart, and a list that is changed,
// left out or comes from another machine can make the check fail, never
// pass where it would not have.

import "core:crypto/hash"
import "core:encoding/json"
import "core:fmt"
import "core:strings"

CERTIFICATES_VERSION :: 1

// How much of a list one reply carries: in hex, with the rest of the reply,
// it stays below the 64 KiB a reply can be.
CERTIFICATES_PIECE :: 30000

Certificate_List :: enum {
	// In the TPM's chain indices (0x01c00100 to 0x01c001ff), in index order.
	Chain,
	// EK certificates the machine keeps, and further certificates of their
	// chain; see tpm/supplied.odin.
	Supplied,
	Supplied_Chain,
}

CERTIFICATE_LIST_NAMES := [Certificate_List]string {
	.Chain          = "chain",
	.Supplied       = "supplied",
	.Supplied_Chain = "supplied_chain",
}

// The most a list holds, and the most a receiver reads of one: as much as
// the TPM's 256 chain indices can hold. The machine's own lists are shorter
// (tpm.MAX_SUPPLIED, tpm.MAX_SUPPLIED_CHAIN).
MAX_CERTIFICATE_LIST :: 256 * MAX_CERTIFICATE_SIZE

certificate_list_by_name :: proc(name: string) -> (list: Certificate_List, ok: bool) {
	for candidate in Certificate_List {
		if CERTIFICATE_LIST_NAMES[candidate] == name {
			return candidate, true
		}
	}
	return {}, false
}

// A list as lacd sends it: DER certificates one after another, and its
// digest.
Sent_Certificates :: struct {
	data:   []u8,
	digest: Digest,
}

// Puts certificates one after another, as they are sent.
join_certificates :: proc(certificates: [][]u8, allocator := context.allocator) -> (list: Sent_Certificates) {
	size := 0
	for certificate in certificates {
		size += len(certificate)
	}
	list.data = make([]u8, size, allocator)
	n := 0
	for certificate in certificates {
		n += copy(list.data[n:], certificate)
	}
	hash.hash_bytes_to_buffer(.SHA256, list.data, list.digest[:])
	return
}

// One piece of a list, as lacd sends it.
@(private = "file")
Certificates_Piece :: struct {
	type:    string,
	version: int,
	list:    string,
	offset:  int,
	size:    int,
	sha256:  string,
	data:    string,
}

// Writes the reply carrying the piece of list `which` that starts at
// `offset`. An empty list is sent as one empty piece, so that the receiver
// can tell a list the machine has none in from one it was not given.
write_certificates_piece :: proc(b: ^strings.Builder, which: Certificate_List, list: Sent_Certificates, offset: int) -> bool {
	if offset < 0 || offset > len(list.data) || (offset == len(list.data) && offset > 0) {
		return false
	}
	digest := list.digest
	end := min(offset + CERTIFICATES_PIECE, len(list.data))
	fmt.sbprintf(
		b,
		`{{"type":"certificates","version":%d,"list":"%s","offset":%d,"size":%d,"sha256":"%s","data":"%s"}}`,
		CERTIFICATES_VERSION, CERTIFICATE_LIST_NAMES[which], offset, len(list.data), to_hex(digest[:]),
		to_hex(list.data[offset:end]),
	)
	strings.write_byte(b, '\n')
	return true
}

// Puts the lists back together from the pieces lacd sent, one per line,
// each list's in order; the pieces of different lists may be mixed. A list's
// pieces must cover it, and it must hash to what they say it does. Returns
// the certificates of each list, and in `given` which lists there were
// pieces of. `problem` is set, and no list returned, if any piece cannot be
// used: then the receiver has to fetch them again.
assemble_certificates :: proc(
	text: string,
	allocator := context.allocator,
) -> (
	lists: [Certificate_List][][]u8,
	given: bit_set[Certificate_List],
	problem: string,
) {
	buffers: [Certificate_List][dynamic]u8
	if given, problem = read_pieces(text, &buffers, allocator); problem != "" {
		for &buffer in buffers {
			delete(buffer)
		}
		return {}, {}, problem
	}
	for which in given {
		lists[which] = split_certificates(buffers[which][:], allocator)
	}
	return
}

@(private = "file")
read_pieces :: proc(
	text: string,
	buffers: ^[Certificate_List][dynamic]u8,
	allocator := context.allocator,
) -> (
	given: bit_set[Certificate_List],
	problem: string,
) {
	text := text
	last: [Certificate_List]Certificates_Piece
	for line in strings.split_lines_iterator(&text) {
		if line == "" {
			continue
		}
		piece: Certificates_Piece
		if json.unmarshal_string(line, &piece, allocator = context.temp_allocator) != nil ||
		   piece.type != "certificates" {
			return given, "malformed"
		}
		if piece.version != CERTIFICATES_VERSION {
			return given, "unsupported version"
		}
		which, known := certificate_list_by_name(piece.list)
		if !known {
			return given, "malformed"
		}
		buffer := &buffers[which]
		first := which not_in given
		length := len(piece.data) / 2
		switch {
		case piece.size < 0 || piece.size > MAX_CERTIFICATE_LIST:
			return given, "too large" if piece.size > 0 else "malformed"
		case !first && (piece.size != last[which].size || piece.sha256 != last[which].sha256):
			return given, "pieces of different lists"
		case piece.offset != len(buffer) || length > piece.size - len(buffer) || (!first && length == 0):
			return given, "pieces missing or out of order"
		}
		if first {
			buffer^ = make([dynamic]u8, 0, piece.size, allocator)
			given += {which}
		}
		start := len(buffer)
		resize(buffer, start + length)
		if !from_hex(piece.data, buffer[start:]) {
			return given, "malformed"
		}
		last[which] = piece
	}
	for which in given {
		if len(buffers[which]) != last[which].size {
			return given, "pieces missing or out of order"
		}
		digest: Digest
		hash.hash_bytes_to_buffer(.SHA256, buffers[which][:], digest[:])
		if to_hex(digest[:]) != last[which].sha256 {
			return given, "does not match its digest"
		}
	}
	return given, ""
}
