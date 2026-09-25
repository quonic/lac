// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Asks the machine's TPM to vouch for lacd's signing key: a quote of the
// platform configuration registers, which record what the machine booted,
// that also covers a hash of the key and of the asker's nonce. What a quote
// does and does not show is described in evidence/attestation.odin.
//
// The TPM is spoken to directly, in the byte format of the TPM 2.0
// specification (part 3 for the commands, part 2 for the structures), through
// the kernel's /dev/tpmrm0. Everything in that format is big-endian, and
// anything of variable size is preceded by its length.

import "core:strings"
import "core:sys/linux"

import "../evidence"

TPM_DEVICE :: "/dev/tpmrm0"

TPM_ST_NO_SESSIONS :: 0x8001
TPM_ST_SESSIONS :: 0x8002
TPM_CC_CREATE_PRIMARY :: 0x0131
TPM_CC_QUOTE :: 0x0158
TPM_CC_PCR_READ :: 0x017e
TPM_RH_OWNER :: 0x40000001
TPM_RH_ENDORSEMENT :: 0x4000000b
TPM_RS_PW :: 0x40000009
TPM_ALG_NULL :: 0x0010
TPM_ALG_ECDSA :: 0x0018
TPM_ALG_ECC :: 0x0023
TPM_ECC_NIST_P256 :: 0x0003

// Of a key: cannot leave this TPM, was made by it, is used with an empty
// password, and signs only what the TPM itself produced. The last is what
// makes its signature on a quote mean something.
TPMA_OBJECT_FIXED_TPM :: 1 << 1
TPMA_OBJECT_FIXED_PARENT :: 1 << 4
TPMA_OBJECT_SENSITIVE_DATA_ORIGIN :: 1 << 5
TPMA_OBJECT_USER_WITH_AUTH :: 1 << 6
TPMA_OBJECT_RESTRICTED :: 1 << 16
TPMA_OBJECT_SIGN :: 1 << 18

TPM_HEADER_SIZE :: 10
COORDINATE_SIZE :: 32

// A TPM takes its time, and lacd does nothing else meanwhile.
ATTESTATION_INTERVAL :: 1000 * MILLISECOND

Tpm :: struct {
	fd:           linux.Fd,
	open:         bool,
	// The signing key, loaded for as long as the device stays open.
	key_handle:   u32,
	ak:           [evidence.AK_SIZE]u8,
	next_allowed: i64, // in now_ns() time
}

Command :: [dynamic]u8

put :: proc(c: ^Command, value: u64, size: uint) {
	for i := size; i > 0; i -= 1 {
		append(c, u8(value >> (8 * (i - 1))))
	}
}

begin_command :: proc(tag: u16, code: u32) -> Command {
	c := make(Command, context.temp_allocator)
	put(&c, u64(tag), 2)
	put(&c, 0, 4) // the size, filled in by tpm_transact
	put(&c, u64(code), 4)
	return c
}

// An authorisation by empty password, which is what the hierarchies and the
// key made below ask for.
put_empty_password :: proc(c: ^Command) {
	put(c, 9, 4) // size of what follows
	put(c, TPM_RS_PW, 4)
	put(c, 0, 2) // no nonce
	put(c, 0, 1) // no session attributes
	put(c, 0, 2) // an empty password
}

put_pcr_selection :: proc(c: ^Command, mask: u32) {
	put(c, 1, 4) // one bank
	put(c, evidence.TPM_ALG_SHA256, 2)
	put(c, 3, 1)
	append(c, u8(mask), u8(mask >> 8), u8(mask >> 16))
}

// For reading a response; once something does not fit, `ok` stays false and
// everything read is empty.
Response :: struct {
	data: []u8,
	ok:   bool,
}

take :: proc(r: ^Response, n: int) -> []u8 {
	if !r.ok || n < 0 || n > len(r.data) {
		r.ok = false
		return nil
	}
	bytes := r.data[:n]
	r.data = r.data[n:]
	return bytes
}

take_number :: proc(r: ^Response, size: int) -> (value: u64) {
	for b in take(r, size) {
		value = value << 8 | u64(b)
	}
	return
}

take_sized :: proc(r: ^Response) -> []u8 {
	return take(r, int(take_number(r, 2)))
}

// Sends a command and returns what follows the header of the response. Not
// ok if the TPM refused.
tpm_transact :: proc(t: ^Tpm, command: ^Command) -> Response {
	size := len(command)
	for i in 0 ..< 4 {
		command[2 + i] = u8(size >> (8 * uint(3 - i)))
	}
	if written, errno := linux.write(t.fd, command[:]); errno != .NONE || written != size {
		return {}
	}
	buffer := make([]u8, 4096, context.temp_allocator)
	n, errno := linux.read(t.fd, buffer)
	if errno != .NONE || n < TPM_HEADER_SIZE {
		return {}
	}
	header := Response{buffer[:TPM_HEADER_SIZE], true}
	take(&header, 2)
	stated := int(take_number(&header, 4))
	code := take_number(&header, 4)
	if stated != n || code != 0 {
		return {}
	}
	return {buffer[TPM_HEADER_SIZE:n], true}
}

// Has the TPM derive a signing key under `hierarchy`. The key comes from a
// secret that stays in the TPM and from the description given here, so the
// same TPM arrives at the same key every time and nothing needs storing.
tpm_create_key :: proc(t: ^Tpm, hierarchy: u32) -> bool {
	c := begin_command(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY)
	put(&c, u64(hierarchy), 4)
	put_empty_password(&c)

	put(&c, 4, 2) // the secret part: an empty password and no data
	put(&c, 0, 2)
	put(&c, 0, 2)

	public := make(Command, context.temp_allocator)
	put(&public, TPM_ALG_ECC, 2)
	put(&public, evidence.TPM_ALG_SHA256, 2)
	put(
		&public,
		TPMA_OBJECT_FIXED_TPM | TPMA_OBJECT_FIXED_PARENT | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN |
		TPMA_OBJECT_USER_WITH_AUTH | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_SIGN,
		4,
	)
	put(&public, 0, 2) // no policy
	put(&public, TPM_ALG_NULL, 2) // not an encryption key
	put(&public, TPM_ALG_ECDSA, 2)
	put(&public, evidence.TPM_ALG_SHA256, 2)
	put(&public, TPM_ECC_NIST_P256, 2)
	put(&public, TPM_ALG_NULL, 2) // no key derivation
	put(&public, 0, 2) // the point is for the TPM to fill in
	put(&public, 0, 2)
	put(&c, u64(len(public)), 2)
	append(&c, ..public[:])

	put(&c, 0, 2) // no outside information
	put(&c, 0, 4) // not tied to any registers

	r := tpm_transact(t, &c)
	handle := u32(take_number(&r, 4))
	take(&r, 4) // size of the parameters
	take(&r, 2) // size of the public part
	take(&r, 2 + 2 + 4) // type, name algorithm, attributes
	take_sized(&r) // policy
	take(&r, 2 + 2 + 2 + 2 + 2) // as asked for above
	x := take_sized(&r)
	y := take_sized(&r)
	if !r.ok || len(x) > COORDINATE_SIZE || len(y) > COORDINATE_SIZE {
		return false
	}
	t.key_handle = handle
	t.ak = {}
	t.ak[0] = 0x04
	copy(t.ak[1 + COORDINATE_SIZE - len(x):], x)
	copy(t.ak[1 + 2 * COORDINATE_SIZE - len(y):], y)
	return true
}

tpm_open :: proc(t: ^Tpm) -> bool {
	if t.open {
		return true
	}
	fd, errno := linux.open(TPM_DEVICE, {.RDWR, .CLOEXEC})
	if errno != .NONE {
		return false
	}
	t.fd = fd
	t.open = true
	// The endorsement hierarchy is the one meant for identifying the
	// machine; where its owner has locked it, the general one will do.
	if !tpm_create_key(t, TPM_RH_ENDORSEMENT) && !tpm_create_key(t, TPM_RH_OWNER) {
		tpm_close(t)
		return false
	}
	return true
}

// Closing the device also unloads the key.
tpm_close :: proc(t: ^Tpm) {
	if t.open {
		linux.close(t.fd)
		t.open = false
	}
}

// Reads the SHA-256 registers. A TPM hands out a few per command, so this
// asks until it has them all. `mask` says which ones it has.
tpm_read_pcrs :: proc(t: ^Tpm) -> (values: [evidence.PCR_COUNT]evidence.Digest, mask: u32, ok: bool) {
	wanted := u32(1) << evidence.PCR_COUNT - 1
	for wanted != 0 {
		c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ)
		put_pcr_selection(&c, wanted)
		r := tpm_transact(t, &c)
		take(&r, 4) // update counter
		if take_number(&r, 4) != 1 {
			return {}, 0, false
		}
		take(&r, 2) // the bank
		given: u32
		for b, i in take(&r, int(take_number(&r, 1))) {
			given |= u32(b) << (8 * uint(i))
		}
		count := int(take_number(&r, 4))
		if !r.ok || given & ~wanted != 0 {
			return {}, 0, false
		}
		// Registers this TPM does not have are simply not given.
		if given == 0 {
			break
		}
		for index in 0 ..< uint(evidence.PCR_COUNT) {
			if given >> index & 1 == 0 {
				continue
			}
			value := take_sized(&r)
			count -= 1
			if !r.ok || len(value) != evidence.DIGEST_SIZE {
				return {}, 0, false
			}
			copy(values[index][:], value)
		}
		if count != 0 {
			return {}, 0, false
		}
		mask |= given
		wanted &~= given
	}
	return values, mask, mask != 0
}

tpm_quote :: proc(
	t: ^Tpm,
	qualifying: evidence.Digest,
	mask: u32,
) -> (quote: []u8, signature: [evidence.QUOTE_SIGNATURE_SIZE]u8, ok: bool) {
	qualifying := qualifying
	c := begin_command(TPM_ST_SESSIONS, TPM_CC_QUOTE)
	put(&c, u64(t.key_handle), 4)
	put_empty_password(&c)
	put(&c, len(qualifying), 2)
	append(&c, ..qualifying[:])
	put(&c, TPM_ALG_NULL, 2) // sign the way the key was made to
	put_pcr_selection(&c, mask)

	r := tpm_transact(t, &c)
	take(&r, 4) // size of the parameters
	quote = take_sized(&r)
	algorithm := take_number(&r, 2)
	take(&r, 2) // hash
	sig_r := take_sized(&r)
	sig_s := take_sized(&r)
	if !r.ok || algorithm != TPM_ALG_ECDSA || len(sig_r) > COORDINATE_SIZE || len(sig_s) > COORDINATE_SIZE {
		return nil, {}, false
	}
	copy(signature[COORDINATE_SIZE - len(sig_r):], sig_r)
	copy(signature[2 * COORDINATE_SIZE - len(sig_s):], sig_s)
	return quote, signature, true
}

// The reply to "attest <nonce>".
attestation_reply :: proc(d: ^Daemon, nonce: string) -> string {
	if !evidence.valid_nonce(nonce) {
		return "error bad request"
	}
	t := &d.tpm
	if now_ns(d) < t.next_allowed {
		return "error busy"
	}
	t.next_allowed = now_ns(d) + ATTESTATION_INTERVAL
	if !tpm_open(t) {
		return "error no tpm"
	}

	qualifying := evidence.qualifying_data(d.reports.public_key[:], nonce)
	// Registers can change between reading them and quoting them; the
	// measurement of files, where it is on, extends one all the time. The
	// values sent must be the ones quoted, so try again if they were not.
	for _ in 0 ..< 3 {
		values, mask, read := tpm_read_pcrs(t)
		if !read {
			break
		}
		selected := make([dynamic]evidence.Digest, context.temp_allocator)
		for index in 0 ..< uint(evidence.PCR_COUNT) {
			if mask >> index & 1 != 0 {
				append(&selected, values[index])
			}
		}
		quote, signature, quoted := tpm_quote(t, qualifying, mask)
		if !quoted {
			break
		}
		parsed, understood := evidence.parse_quote(quote)
		digest := evidence.pcr_digest(selected[:])
		if !understood {
			break
		}
		if string(parsed.pcr_digest) != string(digest[:]) {
			continue
		}
		b := strings.builder_make(context.temp_allocator)
		evidence.write_attestation(&b, nonce, d.reports.public_key[:], t.ak[:], quote, signature[:], selected[:])
		return strings.to_string(b)
	}
	// Whatever went wrong, start afresh next time.
	tpm_close(t)
	return "error tpm failed"
}
