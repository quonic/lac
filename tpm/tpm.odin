// SPDX-License-Identifier: AGPL-3.0-or-later

// Speaks to the machine's TPM directly, in the byte format of the TPM 2.0
// specification (part 3 for the commands, part 2 for the structures), through
// the kernel's /dev/tpmrm0. Everything in that format is big-endian, and
// anything of variable size is preceded by its length.
//
// lacd uses this to have the TPM vouch for its signing key, and lac-hwcheck
// to try the same on a machine's real TPM. What a quote does and does not
// show is described in evidence/attestation.odin.
package tpm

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
TPM_RH_NULL :: 0x40000007
TPM_RS_PW :: 0x40000009
TPM_ALG_NULL :: 0x0010
TPM_ALG_ECDSA :: 0x0018
TPM_ALG_ECC :: 0x0023
TPM_ECC_NIST_P256 :: 0x0003

TPM_HEADER_SIZE :: 10
COORDINATE_SIZE :: 32

Tpm :: struct {
	fd:           linux.Fd,
	open:         bool,
	// The signing key, loaded for as long as the device stays open, and
	// the hierarchy it was made under.
	key_handle:   u32,
	ak:           [evidence.AK_SIZE]u8,
	ak_hierarchy: u32,
	endorsement:  Endorsement,
	// The endorsement hierarchy's password, where the machine's owner set
	// one and gave it; empty otherwise. Never to be printed.
	endorsement_auth: []u8,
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

// An authorisation by password.
put_password :: proc(c: ^Command, password: []u8) {
	put(c, u64(9 + len(password)), 4) // size of what follows
	put(c, TPM_RS_PW, 4)
	put(c, 0, 2) // no nonce
	put(c, 0, 1) // no session attributes
	put(c, u64(len(password)), 2)
	append(c, ..password)
}

// An authorisation by empty password, which is what the hierarchies ask for
// unless the machine's owner set a password, and what the keys made below
// ask for.
put_empty_password :: proc(c: ^Command) {
	put_password(c, nil)
}

// The password for `hierarchy`: the endorsement hierarchy's as given, and
// none for the others.
hierarchy_password :: proc(t: ^Tpm, hierarchy: u32) -> []u8 {
	return t.endorsement_auth if hierarchy == TPM_RH_ENDORSEMENT else nil
}

put_pcr_selection :: proc(c: ^Command, mask: u32) {
	put(c, 1, 4) // one bank
	put(c, evidence.TPM_ALG_SHA256, 2)
	put(c, 3, 1)
	append(c, u8(mask), u8(mask >> 8), u8(mask >> 16))
}

// For reading a response; once something does not fit, `ok` stays false and
// everything read is empty. `code` is the TPM's response code when it
// refused the command.
Response :: struct {
	data: []u8,
	ok:   bool,
	code: u32,
}

// Whether the TPM refused a command because an authorisation was wrong:
// TPM_RC_AUTH_FAIL or TPM_RC_BAD_AUTH, in the format that also says which
// handle or session it was about.
auth_refused :: proc(code: u32) -> bool {
	RC_FMT1 :: 0x080
	RC_AUTH_FAIL :: 0x00e
	RC_BAD_AUTH :: 0x022
	return code & RC_FMT1 != 0 && (code & 0x3f == RC_AUTH_FAIL || code & 0x3f == RC_BAD_AUTH)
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
transact :: proc(t: ^Tpm, command: ^Command) -> Response {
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
	header := Response{data = buffer[:TPM_HEADER_SIZE], ok = true}
	take(&header, 2)
	stated := int(take_number(&header, 4))
	code := take_number(&header, 4)
	if stated != n || code != 0 {
		return {code = u32(code)}
	}
	return {data = buffer[TPM_HEADER_SIZE:n], ok = true}
}

// Has the TPM derive a signing key under `hierarchy`. The key comes from a
// secret that stays in the TPM and from the description given here, so the
// same TPM arrives at the same key every time and nothing needs storing;
// under the null hierarchy, until the TPM is next reset.
create_key :: proc(t: ^Tpm, hierarchy: u32) -> bool {
	c := begin_command(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY)
	put(&c, u64(hierarchy), 4)
	put_password(&c, hierarchy_password(t, hierarchy))

	put(&c, 4, 2) // the secret part: an empty password and no data
	put(&c, 0, 2)
	put(&c, 0, 2)

	// Described in evidence, where the receiver rebuilds it to know the
	// key's name.
	public := evidence.ak_public(nil, context.temp_allocator)
	put(&c, u64(len(public)), 2)
	append(&c, ..public)

	put(&c, 0, 2) // no outside information
	put(&c, 0, 4) // not tied to any registers

	r := transact(t, &c)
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
	t.ak_hierarchy = hierarchy
	t.ak = {}
	t.ak[0] = 0x04
	copy(t.ak[1 + COORDINATE_SIZE - len(x):], x)
	copy(t.ak[1 + 2 * COORDINATE_SIZE - len(y):], y)
	return true
}

open :: proc(t: ^Tpm) -> bool {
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
	// machine; where its owner has locked it, the general one will do, and
	// where that is locked too, the null hierarchy, which no password can
	// lock but which has a new secret after every reset of the TPM.
	if !create_key(t, TPM_RH_ENDORSEMENT) && !create_key(t, TPM_RH_OWNER) && !create_key(t, TPM_RH_NULL) {
		close(t)
		return false
	}
	read_endorsement(t)
	return true
}

// Opens the device and reads what the TPM says about its endorsement keys
// (read_endorsement), without making the signing key: for a program that
// needs only that, lac-ek-fetch.
open_endorsement :: proc(t: ^Tpm) -> bool {
	if !t.open {
		fd, errno := linux.open(TPM_DEVICE, {.RDWR, .CLOEXEC})
		if errno != .NONE {
			return false
		}
		t.fd = fd
		t.open = true
	}
	read_endorsement(t)
	return true
}

// Closing the device also unloads the key.
close :: proc(t: ^Tpm) {
	if t.open {
		linux.close(t.fd)
		t.open = false
	}
}

// Reads the SHA-256 registers. A TPM hands out a few per command, so this
// asks until it has them all. `mask` says which ones it has.
read_pcrs :: proc(t: ^Tpm) -> (values: [evidence.PCR_COUNT]evidence.Digest, mask: u32, ok: bool) {
	wanted := u32(1) << evidence.PCR_COUNT - 1
	for wanted != 0 {
		c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ)
		put_pcr_selection(&c, wanted)
		r := transact(t, &c)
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

quote :: proc(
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

	r := transact(t, &c)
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


// A quote of every SHA-256 register over `qualifying`, with the values it
// covers, lowest register first. Registers can change between reading them
// and quoting them; the measurement of files, where it is on, extends one
// all the time. The values given must be the ones quoted, so this tries
// again if they were not. On failure the device is closed, so that the next
// attempt starts afresh.
attest :: proc(
	t: ^Tpm,
	qualifying: evidence.Digest,
) -> (
	quoted: []u8,
	signature: [evidence.QUOTE_SIGNATURE_SIZE]u8,
	values: []evidence.Digest,
	ok: bool,
) {
	if !open(t) {
		return
	}
	for _ in 0 ..< 3 {
		read_values, mask, read := read_pcrs(t)
		if !read {
			break
		}
		selected := make([dynamic]evidence.Digest, context.temp_allocator)
		for index in 0 ..< uint(evidence.PCR_COUNT) {
			if mask >> index & 1 != 0 {
				append(&selected, read_values[index])
			}
		}
		q, sig, made := quote(t, qualifying, mask)
		if !made {
			break
		}
		parsed, understood := evidence.parse_quote(q)
		if !understood {
			break
		}
		digest := evidence.pcr_digest(selected[:])
		if string(parsed.pcr_digest) != string(digest[:]) {
			continue
		}
		return q, sig, selected[:], true
	}
	close(t)
	return
}
