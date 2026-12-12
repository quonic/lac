// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:crypto/ecdsa"
import "core:crypto/hash"
import "core:encoding/json"
import "core:fmt"
import "core:strings"

// A report is signed by a key lacd made up when it started, which by itself
// says nothing about the machine. An attestation is the machine's TPM signing
// a quote: the values of its platform configuration registers, which record
// what the machine booted, together with a hash of lacd's key and the
// receiver's nonce.
//
// A valid one says: a machine holding this TPM key booted into this state,
// and something running on it, after the nonce was issued, asked the TPM to
// vouch for this report key. It does not say that the something was lacd.
// That only follows if the boot state is one in which nothing else could
// have asked, which is for the receiver to judge from the register values.
//
// The quote also covers a checkpoint: the session's newest record number
// and chain value when lacd asked. A report key copied out of lacd's memory
// signs whatever its holder likes, but records up to the checkpoint must
// still chain to the value the TPM vouched for; see verify_report. Only
// records after the receiver's last attestation can be forged that way.

// Version 2 adds the TPM's endorsement keys and their certificates; version
// 3 the checkpoint; version 4 the kernel command line; version 5 the size
// of each event log; version 6 the EK certificates, and further
// certificates of their chain, the machine keeps outside the TPM.
ATTESTATION_VERSION :: 6

PCR_COUNT :: 24

// The TPM's signing key is on the NIST P-256 curve: a point, encoded as 0x04
// and its two coordinates.
AK_SIZE :: 65
QUOTE_SIGNATURE_SIZE :: 64

// From the TPM 2.0 specification, part 2.
TPM_GENERATED_VALUE :: 0xff544347
TPM_ST_ATTEST_QUOTE :: 0x8018
TPM_ALG_SHA256 :: 0x000b

// Where a session's log stood when an attestation was asked for: the
// number of its newest record and the chain value after it (the log's
// genesis value if it had none).
Checkpoint :: struct {
	session: u64,
	last:    u64,
	chain:   Digest,
}

// What the TPM is asked to include in the quote on lacd's behalf. Everything
// of fixed size comes before the nonce, so that no two inputs run together.
qualifying_data :: proc(key: []u8, checkpoint: Checkpoint, nonce: string) -> (digest: Digest) {
	checkpoint := checkpoint
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	hash.update(&ctx, transmute([]u8)string("lac attest v2\n"))
	hash.update(&ctx, key)
	number: [8]u8
	for value in ([2]u64{checkpoint.session, checkpoint.last}) {
		for i in 0 ..< 8 {
			number[i] = u8(value >> (8 * uint(i)))
		}
		hash.update(&ctx, number[:])
	}
	hash.update(&ctx, checkpoint.chain[:])
	hash.update(&ctx, transmute([]u8)nonce)
	hash.final(&ctx, digest[:])
	return
}

// The digest a quote carries for a set of register values.
pcr_digest :: proc(values: []Digest) -> (digest: Digest) {
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	for &value in values {
		hash.update(&ctx, value[:])
	}
	hash.final(&ctx, digest[:])
	return
}

// The parts of a quote (a TPMS_ATTEST structure) that matter here.
Quote :: struct {
	extra_data:       []u8,
	// How often the TPM was reset and restarted, which changes on reboot
	// and on resume.
	reset_count:      u32,
	restart_count:    u32,
	firmware_version: u64,
	// Which SHA-256 registers the quote covers, one bit each.
	pcr_mask:         u32,
	pcr_digest:       []u8,
}

@(private)
Reader :: struct {
	data: []u8,
	ok:   bool,
}

@(private)
take :: proc(r: ^Reader, n: int) -> []u8 {
	if !r.ok || n < 0 || n > len(r.data) {
		r.ok = false
		return nil
	}
	bytes := r.data[:n]
	r.data = r.data[n:]
	return bytes
}

@(private)
take_number :: proc(r: ^Reader, size: int) -> (value: u64) {
	for b in take(r, size) {
		value = value << 8 | u64(b)
	}
	return
}

// A length followed by that many bytes, which is how the TPM writes anything
// of variable size.
@(private)
take_sized :: proc(r: ^Reader) -> []u8 {
	return take(r, int(take_number(r, 2)))
}

parse_quote :: proc(bytes: []u8) -> (quote: Quote, ok: bool) {
	r := Reader{bytes, true}
	magic := take_number(&r, 4)
	type := take_number(&r, 2)
	take_sized(&r) // the name of the signing key
	quote.extra_data = take_sized(&r)
	take(&r, 8) // the TPM's clock
	quote.reset_count = u32(take_number(&r, 4))
	quote.restart_count = u32(take_number(&r, 4))
	take(&r, 1)
	quote.firmware_version = take_number(&r, 8)

	selections := take_number(&r, 4)
	if !r.ok || magic != TPM_GENERATED_VALUE || type != TPM_ST_ATTEST_QUOTE || selections != 1 {
		return {}, false
	}
	algorithm := take_number(&r, 2)
	bitmap := take(&r, int(take_number(&r, 1)))
	if algorithm != TPM_ALG_SHA256 || len(bitmap) > 4 {
		return {}, false
	}
	for b, i in bitmap {
		quote.pcr_mask |= u32(b) << (8 * uint(i))
	}
	// A TPM has registers 0 to 23, and the rest of these checks know only
	// those; a quote that claims to cover another is not one to use.
	if quote.pcr_mask >> PCR_COUNT != 0 {
		return {}, false
	}
	quote.pcr_digest = take_sized(&r)
	return quote, r.ok && len(r.data) == 0
}

Attestation_Expectation :: struct {
	nonce: string,
	// The report key this is meant to vouch for, in hex.
	key:   string,
	// The TPM key this machine enrolled with, in hex; "" on first contact.
	ak:    string,
}

Attestation :: struct {
	valid:            bool,
	problem:          string,
	// In hex, to remember for this machine.
	ak:               string,
	reset_count:      u32,
	restart_count:    u32,
	firmware_version: u64,
	// The checkpoint: the session, its record number and chain value in hex,
	// for verify_report.
	session:          u64,
	last:             u64,
	chain:            string,
	pcr_mask:         u32,
	// The covered registers' values in hex, lowest register first, and
	// the same as bytes.
	pcrs:             []string,
	pcr_values:       []Digest,
	// The TPM's endorsement keys and further certificates of their chain,
	// and the EK certificates and certificates of their chain the machine
	// keeps outside the TPM, as sent along; nothing vouches for these. See
	// ek.odin.
	ek:               []Ek,
	ek_chain:         [][]u8,
	ek_supplied:      [][]u8,
	ek_chain_supplied: [][]u8,
	// The kernel command line as the machine says it is, which nothing
	// vouches for; see read_boot.
	cmdline:          string,
	// How much of each event log there was when the quote was made.
	logs:             [Measurement_Log]Log_State,
}

// What an attestation says about one of the event logs.
Log_State :: struct {
	// Its size right after the quote, which holds everything the quote
	// covers; it can hold more.
	size:    int,
	// Why lacd does not serve it: "none" if the machine has none,
	// "withheld" if its owner did not allow it, "too large".
	problem: string,
}

@(private)
Attestation_Record :: struct {
	type:      string,
	version:   int,
	nonce:     string,
	key:       string,
	session:   u64,
	last:      u64,
	chain:     string,
	ak:        string,
	quote:     string,
	signature: string,
	pcrs:      []string,
	ek:        []Ek_Record,
	ek_chain:  []string,
	ek_supplied: []string,
	ek_chain_supplied: []string,
	cmdline:   string,
	logs:      map[string]Log_State,
}

@(private)
Ek_Record :: struct {
	template:    string,
	nv_index:    string,
	public:      string,
	certificate: string, // "" for null
}

// Writes the record lacd answers an attestation request with.
write_attestation :: proc(
	b: ^strings.Builder,
	nonce: string,
	key: []u8,
	checkpoint: Checkpoint,
	ak, quote, signature: []u8,
	pcrs: []Digest,
	ek: []Ek,
	ek_chain: [][]u8,
	ek_supplied: [][]u8,
	ek_chain_supplied: [][]u8,
	cmdline: []u8,
	logs: [Measurement_Log]Log_State,
) {
	checkpoint := checkpoint
	fmt.sbprintf(
		b,
		`{{"type":"attestation","version":%d,"nonce":"%s","key":"%s","session":%d,"last":%d,"chain":"%s",` +
		`"ak":"%s","quote":"%s","signature":"%s","pcrs":[`,
		ATTESTATION_VERSION, nonce, to_hex(key), checkpoint.session, checkpoint.last, to_hex(checkpoint.chain[:]),
		to_hex(ak), to_hex(quote), to_hex(signature),
	)
	for &value, i in pcrs {
		fmt.sbprintf(b, `%s"%s"`, "," if i > 0 else "", to_hex(value[:]))
	}
	strings.write_string(b, `],"ek":[`)
	for key, i in ek {
		fmt.sbprintf(
			b,
			`%s{{"template":"%s","nv_index":"%08x","public":"%s","certificate":`,
			"," if i > 0 else "", key.template, key.nv_index, to_hex(key.public),
		)
		if key.certificate == nil {
			strings.write_string(b, "null}")
		} else {
			fmt.sbprintf(b, `"%s"}}`, to_hex(key.certificate))
		}
	}
	lists := [?]struct {
		name:         string,
		certificates: [][]u8,
	}{{"ek_chain", ek_chain}, {"ek_supplied", ek_supplied}, {"ek_chain_supplied", ek_chain_supplied}}
	for list in lists {
		fmt.sbprintf(b, `],"%s":[`, list.name)
		for certificate, i in list.certificates {
			fmt.sbprintf(b, `%s"%s"`, "," if i > 0 else "", to_hex(certificate))
		}
	}
	// In hex, since it can be any bytes.
	fmt.sbprintf(b, `],"cmdline":"%s","logs":{{`, to_hex(cmdline))
	for state, which in logs {
		fmt.sbprintf(b, `%s"%s":`, "," if which != min(Measurement_Log) else "", LOG_NAMES[which])
		if state.problem != "" {
			fmt.sbprintf(b, `{{"problem":"%s"}}`, state.problem)
		} else {
			fmt.sbprintf(b, `{{"size":%d}}`, state.size)
		}
	}
	strings.write_string(b, "}}\n")
}

// Checks an attestation record: that the quote is signed by the TPM key it
// names, was made for this nonce and this report key, and that the register
// values sent along are the ones it covers.
verify_attestation :: proc(
	text: string,
	expected: Attestation_Expectation,
	allocator := context.allocator,
) -> (result: Attestation) {
	record: Attestation_Record
	line := strings.trim_suffix(text, "\n")
	if json.unmarshal_string(line, &record, allocator = allocator) != nil || record.type != "attestation" {
		result.problem = "malformed"
		return
	}
	if record.version != ATTESTATION_VERSION {
		result.problem = "unsupported version"
		return
	}

	key: [KEY_SIZE]u8
	ak: [AK_SIZE]u8
	signature: [QUOTE_SIGNATURE_SIZE]u8
	checkpoint := Checkpoint {
		session = record.session,
		last    = record.last,
	}
	quote_bytes := make([]u8, len(record.quote) / 2, allocator)
	public_key: ecdsa.Public_Key
	if !from_hex(record.key, key[:]) || !from_hex(record.ak, ak[:]) || !from_hex(record.chain, checkpoint.chain[:]) ||
	   !from_hex(record.signature, signature[:]) || !from_hex(record.quote, quote_bytes) ||
	   !ecdsa.public_key_set_bytes(&public_key, .SECP256R1, ak[:]) {
		result.problem = "malformed"
		return
	}
	if !ecdsa.verify_raw(&public_key, .SHA256, quote_bytes, signature[:]) {
		result.problem = "bad signature"
		return
	}

	// From here on the quote is what the holder of the TPM key signed.
	if expected.ak != "" && record.ak != expected.ak {
		result.problem = "signed by a different TPM key"
		return
	}
	quote, parsed := parse_quote(quote_bytes)
	if !parsed {
		result.problem = "not a quote of SHA-256 registers"
		return
	}
	if record.nonce != expected.nonce || record.key != expected.key {
		result.problem = "not an answer to this nonce and key"
		return
	}
	qualifying := qualifying_data(key[:], checkpoint, record.nonce)
	if string(quote.extra_data) != string(qualifying[:]) {
		result.problem = "quote was not made for this nonce, key and checkpoint"
		return
	}

	covered := 0
	for bit in 0 ..< uint(32) {
		covered += int(quote.pcr_mask >> bit & 1)
	}
	values := make([]Digest, len(record.pcrs), allocator)
	for value, i in record.pcrs {
		if !from_hex(value, values[i][:]) {
			result.problem = "malformed"
			return
		}
	}
	digest := pcr_digest(values)
	if covered != len(values) || string(quote.pcr_digest) != string(digest[:]) {
		result.problem = "register values do not match the quote"
		return
	}

	result.valid = true
	result.ak = record.ak
	result.reset_count = quote.reset_count
	result.restart_count = quote.restart_count
	result.firmware_version = quote.firmware_version
	result.session = record.session
	result.last = record.last
	result.chain = record.chain
	result.pcr_mask = quote.pcr_mask
	result.pcrs = record.pcrs
	result.pcr_values = values

	// The endorsement keys are not covered by the quote, but must at
	// least be well-formed.
	keys := make([]Ek, len(record.ek), allocator)
	for entry, i in record.ek {
		keys[i].template = entry.template
		keys[i].public = make([]u8, len(entry.public) / 2, allocator)
		index: [4]u8
		if !from_hex(entry.nv_index, index[:]) || !from_hex(entry.public, keys[i].public) {
			return {problem = "malformed"}
		}
		keys[i].nv_index = u32(index[0]) << 24 | u32(index[1]) << 16 | u32(index[2]) << 8 | u32(index[3])
		if entry.certificate != "" {
			keys[i].certificate = make([]u8, len(entry.certificate) / 2, allocator)
			if !from_hex(entry.certificate, keys[i].certificate) {
				return {problem = "malformed"}
			}
		}
	}
	certificates :: proc(hex: []string, allocator := context.allocator) -> (list: [][]u8, ok: bool) {
		list = make([][]u8, len(hex), allocator)
		for certificate, i in hex {
			list[i] = make([]u8, len(certificate) / 2, allocator)
			if !from_hex(certificate, list[i]) {
				return nil, false
			}
		}
		return list, true
	}
	chain, chain_ok := certificates(record.ek_chain, allocator)
	supplied, supplied_ok := certificates(record.ek_supplied, allocator)
	chain_supplied, chain_supplied_ok := certificates(record.ek_chain_supplied, allocator)
	if !chain_ok || !supplied_ok || !chain_supplied_ok {
		return {problem = "malformed"}
	}
	cmdline := make([]u8, len(record.cmdline) / 2, allocator)
	if !from_hex(record.cmdline, cmdline) {
		return {problem = "malformed"}
	}
	for which in Measurement_Log {
		state, stated := record.logs[LOG_NAMES[which]]
		if !stated {
			state.problem = "not stated"
		} else if state.problem == "" && (state.size <= 0 || state.size > MAX_LOG_SIZE[which]) {
			return {problem = "malformed"}
		}
		result.logs[which] = state
	}
	result.ek = keys
	result.ek_chain = chain
	result.ek_supplied = supplied
	result.ek_chain_supplied = chain_supplied
	result.cmdline = string(cmdline)
	return
}
