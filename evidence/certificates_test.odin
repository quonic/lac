// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:fmt"
import "core:log"
import "core:strings"
import "core:testing"

// Something split_certificates takes for a DER certificate of `size` bytes
// in all, filled with `fill`.
@(private = "file")
fake_certificate :: proc(size: int, fill: u8) -> []u8 {
	der := make([]u8, size, context.temp_allocator)
	der[0] = 0x30
	der[1] = 0x82
	der[2] = u8((size - 4) >> 8)
	der[3] = u8(size - 4)
	for &b in der[4:] {
		b = fill
	}
	return der
}

// The largest attestation lacd can send, every part as large as it can be,
// still fits in one reply: the promise LAC_REPLY_MAX makes.
@(test)
the_largest_attestation_fits_in_a_reply :: proc(t: ^testing.T) {
	nonce := strings.repeat("f", MAX_NONCE_LENGTH, context.temp_allocator)
	key: [KEY_SIZE]u8
	checkpoint := Checkpoint {
		session = max(u64),
		last    = max(u64),
	}
	ak: [AK_SIZE]u8
	quote := make([]u8, MAX_QUOTE, context.temp_allocator)
	signature: [QUOTE_SIGNATURE_SIZE]u8
	pcrs := make([]Digest, PCR_COUNT, context.temp_allocator)
	keys := make([]Ek, MAX_EKS, context.temp_allocator)
	for &key in keys {
		key = {
			template    = "H-3", // as long as any
			nv_index    = 0x01c00016,
			public      = make([]u8, MAX_EK_PUBLIC, context.temp_allocator),
			certificate = fake_certificate(MAX_CERTIFICATE_SIZE, 0xab),
		}
	}
	cmdline := make([]u8, MAX_CMDLINE, context.temp_allocator)
	logs: [Measurement_Log]Log_State
	for &state in logs {
		state.problem = "too large" // longer than any size
	}

	b := strings.builder_make(context.temp_allocator)
	write_attestation(&b, nonce, key[:], checkpoint, ak[:], quote, signature[:], pcrs, keys, cmdline, logs)
	size := len(strings.to_string(b))
	testing.expectf(t, size <= MAX_REPLY, "the largest attestation is %d bytes, more than the %d a reply can be", size, MAX_REPLY)
	log.infof("the largest attestation is %d bytes of %d", size, MAX_REPLY)
}

// Every piece of every list, as lacd sends them; a list with nothing in it
// is one empty piece.
@(private = "file")
pieces_of :: proc(all: [Certificate_List][][]u8) -> string {
	b := strings.builder_make(context.temp_allocator)
	for certificates, which in all {
		list := join_certificates(certificates, context.temp_allocator)
		for offset := 0; offset == 0 || offset < len(list.data); offset += CERTIFICATES_PIECE {
			testing_assert(write_certificates_piece(&b, which, list, offset))
		}
	}
	return strings.to_string(b)
}

@(private = "file")
testing_assert :: proc(ok: bool, loc := #caller_location) {
	assert(ok, "", loc)
}

@(private = "file")
some_lists :: proc() -> (all: [Certificate_List][][]u8) {
	// More than one piece's worth in the chain, as a TPM with large
	// certificates in many chain indices has.
	chain := make([][]u8, 20, context.temp_allocator)
	for &certificate, i in chain {
		certificate = fake_certificate(2000 + i, u8(i))
	}
	all[.Chain] = chain
	supplied_chain := make([][]u8, 1, context.temp_allocator)
	supplied_chain[0] = fake_certificate(1500, 0xee)
	all[.Supplied_Chain] = supplied_chain
	return
}

@(test)
certificates_sent_in_pieces_are_put_back_together :: proc(t: ^testing.T) {
	all := some_lists()
	pieces := pieces_of(all)
	testing.expect(t, strings.count(pieces, `"list":"chain"`) > 1)
	testing.expect_value(t, strings.count(pieces, `"list":"supplied",`), 1)

	lists, given, problem := assemble_certificates(pieces, context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, given, bit_set[Certificate_List]{.Chain, .Supplied, .Supplied_Chain})
	for which in Certificate_List {
		testing.expect_value(t, len(lists[which]), len(all[which]))
		for certificate, i in lists[which] {
			testing.expect(t, string(certificate) == string(all[which][i]))
		}
	}

	// Each piece is a reply, and fits in one.
	text := pieces
	for line in strings.split_lines_iterator(&text) {
		testing.expect(t, len(line) + 1 <= MAX_REPLY)
	}

	// The pieces of different lists may come mixed, as long as each list's
	// are in order.
	lines := strings.split_lines(strings.trim_suffix(pieces, "\n"), context.temp_allocator)
	last := lines[len(lines) - 1]
	copy(lines[1:], lines[:len(lines) - 1])
	lines[0] = last
	mixed := strings.join(lines, "\n", context.temp_allocator)
	_, _, problem = assemble_certificates(mixed, context.temp_allocator)
	testing.expect_value(t, problem, "")

	// Lists not given are not there, and are not a problem.
	_, given, problem = assemble_certificates(lines[0], context.temp_allocator)
	testing.expect_value(t, problem, "")
	testing.expect_value(t, given, bit_set[Certificate_List]{.Supplied_Chain})
}

@(test)
certificates_changed_missing_or_mixed_up_are_caught :: proc(t: ^testing.T) {
	all := some_lists()
	pieces := pieces_of(all)
	lines := strings.split_lines(strings.trim_suffix(pieces, "\n"), context.temp_allocator)

	// One hex digit changed in transit.
	at := strings.index(lines[1], `"data":"`) + len(`"data":"`) + 100
	digit := "1" if lines[1][at] == '0' else "0"
	changed := strings.concatenate({lines[1][:at], digit, lines[1][at + 1:]}, context.temp_allocator)
	cases := [?]struct {
		text, problem: string,
	} {
		{strings.join({lines[0], changed, lines[2]}, "\n", context.temp_allocator), "does not match its digest"},
		{strings.join({lines[0], lines[2]}, "\n", context.temp_allocator), "pieces missing or out of order"},
		{lines[0], "pieces missing or out of order"},
		{strings.join({lines[1], lines[0]}, "\n", context.temp_allocator), "pieces missing or out of order"},
		{`{"type":"event_log"}`, "malformed"},
		{strings.concatenate({lines[0][:len(lines[0]) - 1], `,"list":"other"}`}, context.temp_allocator), "malformed"},
	}
	for c in cases {
		_, _, problem := assemble_certificates(c.text, context.temp_allocator)
		testing.expect_value(t, problem, c.problem)
	}

	older, _ := strings.replace(pieces, `"version":1,`, `"version":2,`, 1, context.temp_allocator)
	_, _, problem := assemble_certificates(older, context.temp_allocator)
	testing.expect_value(t, problem, "unsupported version")

	// The second piece of a list that changed between the two requests,
	// as when lac-ek-fetch writes while a game fetches.
	other := some_lists()
	other[.Chain][0] = fake_certificate(2000, 0x77)
	other_lines := strings.split_lines(pieces_of(other), context.temp_allocator)
	_, _, problem = assemble_certificates(strings.join({lines[0], other_lines[1]}, "\n", context.temp_allocator), context.temp_allocator)
	testing.expect_value(t, problem, "pieces of different lists")

	// lacd sends no piece past the end, nor an empty one at the end.
	list := join_certificates(all[.Chain], context.temp_allocator)
	b := strings.builder_make(context.temp_allocator)
	testing.expect(t, !write_certificates_piece(&b, .Chain, list, len(list.data)))
	testing.expect(t, !write_certificates_piece(&b, .Chain, list, len(list.data) + 1))
	testing.expect(t, write_certificates_piece(&b, .Supplied, join_certificates(nil, context.temp_allocator), 0))
	testing.expect(t, strings.contains(strings.to_string(b), fmt.tprintf(`"list":"supplied","offset":0,"size":0,`)))
}
