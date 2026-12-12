// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

// The endorsement key: the TPM's own key, made from a secret its maker put
// in it, and the certificate the maker issued for it. The certificate says
// "this key is in a TPM we made", which is what tells a real TPM from a
// program that acts like one. Where the TCG's "EK Credential Profile" says,
// the certificate is in the TPM's non-volatile memory, under an index that
// depends on the kind of key, and the key itself is made again on demand
// from a standard description (a template); the same TPM arrives at the
// same key every time.
//
// What is read here is handed on as it is; evidence/ek.odin checks it.

import "../evidence"

TPM_CC_NV_READ :: 0x014e
TPM_CC_NV_READ_PUBLIC :: 0x0169
TPM_CC_GET_CAPABILITY :: 0x017a
TPM_CC_FLUSH_CONTEXT :: 0x0165
TPM_CC_READ_PUBLIC :: 0x0173
TPM_CAP_HANDLES :: 0x00000001
TPM_CAP_TPM_PROPERTIES :: 0x00000006
TPM_PT_NV_BUFFER_MAX :: 0x0000012c
TPM_PT_MANUFACTURER :: 0x00000105
TPM_ALG_RSA :: 0x0001
TPM_ALG_AES :: 0x0006
TPM_ALG_CFB :: 0x0043
TPM_ALG_SHA384 :: 0x000c
TPM_ECC_NIST_P384 :: 0x0004
TPMA_NV_OWNERREAD :: 1 << 17
TPMA_NV_AUTHREAD :: 1 << 18

// Where makers put EK certificates, and further certificates of the chain
// above them.
EK_NV_FIRST :: 0x01c00000
EK_NV_LAST :: 0x01c0001f
EK_CHAIN_NV_FIRST :: 0x01c00100
EK_CHAIN_NV_LAST :: 0x01c001ff

// No certificate is this large; more is not read.
MAX_NV_SIZE :: evidence.MAX_CERTIFICATE_SIZE

// Of an EK: cannot leave this TPM, was made by it, is used through a
// policy, decrypts only what the TPM itself made. The high range adds use
// with the (empty) password.
TPMA_OBJECT_FIXED_TPM :: 1 << 1
TPMA_OBJECT_FIXED_PARENT :: 1 << 4
TPMA_OBJECT_SENSITIVE_DATA_ORIGIN :: 1 << 5
TPMA_OBJECT_USER_WITH_AUTH :: 1 << 6
TPMA_OBJECT_ADMIN_WITH_POLICY :: 1 << 7
TPMA_OBJECT_RESTRICTED :: 1 << 16
TPMA_OBJECT_DECRYPT :: 1 << 17
EK_ATTRIBUTES_LOW ::
	TPMA_OBJECT_FIXED_TPM | TPMA_OBJECT_FIXED_PARENT | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN |
	TPMA_OBJECT_ADMIN_WITH_POLICY | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT
EK_ATTRIBUTES_HIGH :: EK_ATTRIBUTES_LOW | TPMA_OBJECT_USER_WITH_AUTH

// The policies EKs are made with: PolicySecret(TPM_RH_ENDORSEMENT), and, in
// the high range, that or one an NV index of the maker's names.
POLICY_A_SHA256 := [32]u8 {
	0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
	0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
}
POLICY_B_SHA384 := [48]u8 {
	0xb2, 0x6e, 0x7d, 0x28, 0xd1, 0x1a, 0x50, 0xbc, 0x53, 0xd8, 0x82, 0xbc, 0xf5, 0xfd, 0x3a, 0x1a,
	0x07, 0x41, 0x48, 0xbb, 0x35, 0xd3, 0xb4, 0xe4, 0xcb, 0x1c, 0x0a, 0xd9, 0xbd, 0xe4, 0x19, 0xca,
	0xcb, 0x47, 0xba, 0x09, 0x69, 0x96, 0x46, 0x15, 0x0f, 0x9f, 0xc0, 0x00, 0xf3, 0xf8, 0x0e, 0x12,
}

// The templates lac knows, from the EK Credential Profile, by the NV index
// their certificate is at. Others a TPM may have are listed as unknown.
// `persistent` is the handle the TCG sets aside for keeping that EK in the
// TPM, where tpm2-tools and Windows often leave it.
Ek_Template :: struct {
	name:       string,
	nv_index:   u32,
	type:       u16, // TPM_ALG_RSA or TPM_ALG_ECC
	curve:      u16, // for ECC
	high:       bool,
	persistent: u32,
}

EK_TEMPLATES := [?]Ek_Template {
	{name = "L-1", nv_index = 0x01c00002, type = TPM_ALG_RSA, persistent = 0x81010001},
	{name = "L-2", nv_index = 0x01c0000a, type = TPM_ALG_ECC, curve = TPM_ECC_NIST_P256, persistent = 0x81010002},
	{name = "H-3", nv_index = 0x01c00016, type = TPM_ALG_ECC, curve = TPM_ECC_NIST_P384, high = true},
}

// An attestation has room for no more; see evidence.MAX_EKS.
#assert(len(EK_TEMPLATES) <= evidence.MAX_EKS)

// What the TPM has to say about its endorsement key.
Endorsement :: struct {
	read:        bool,
	keys:        [dynamic]evidence.Ek,
	// DER certificates found in the chain indices, in index order.
	chain:       [dynamic][]u8,
	// The indices this TPM has in the range EK certificates and their
	// templates are kept in, for telling which kinds a TPM has.
	nv_present:  [dynamic]u32,
	// Some EK could not be made because the endorsement hierarchy has a
	// password lacd was not given.
	auth_refused: bool,
}

// The EK's public area for `template`: a TPMT_PUBLIC. Its last
// `unique_size` bytes are the starting point the TPM replaces with the key.
ek_template_public :: proc(template: Ek_Template) -> (p: Command, unique_size: int) {
	p = make(Command, context.temp_allocator)
	put(&p, u64(template.type), 2)
	if template.high {
		put(&p, TPM_ALG_SHA384 if template.curve == TPM_ECC_NIST_P384 else evidence.TPM_ALG_SHA256, 2)
		put(&p, EK_ATTRIBUTES_HIGH, 4)
	} else {
		put(&p, evidence.TPM_ALG_SHA256, 2)
		put(&p, EK_ATTRIBUTES_LOW, 4)
	}
	policy := POLICY_B_SHA384[:] if template.high else POLICY_A_SHA256[:]
	put(&p, u64(len(policy)), 2)
	append(&p, ..policy)

	// Symmetric: AES in CFB mode, 256 bits for the SHA-384 templates.
	put(&p, TPM_ALG_AES, 2)
	put(&p, 256 if template.curve == TPM_ECC_NIST_P384 else 128, 2)
	put(&p, TPM_ALG_CFB, 2)
	put(&p, TPM_ALG_NULL, 2) // no scheme
	if template.type == TPM_ALG_RSA {
		put(&p, 2048, 2)
		put(&p, 0, 4) // the default exponent
		// The low range starts the key from zeros of the key's size; the
		// high range from nothing.
		size := 0 if template.high else 256
		put(&p, u64(size), 2)
		for _ in 0 ..< size {
			append(&p, 0)
		}
		unique_size = 2 + size
	} else {
		put(&p, u64(template.curve), 2)
		put(&p, TPM_ALG_NULL, 2) // no key derivation function
		size := 0 if template.high else 32
		for _ in 0 ..< 2 {
			put(&p, u64(size), 2)
			for _ in 0 ..< size {
				append(&p, 0)
			}
		}
		unique_size = 2 * (2 + size)
	}
	return
}

// Has the TPM make the EK of `template`, and returns its handle, still
// loaded, and its public area as the TPM gives it. `refused` says the
// endorsement hierarchy's password was wanted.
create_ek :: proc(t: ^Tpm, template: Ek_Template) -> (handle: u32, public: []u8, ok: bool, refused: bool) {
	c := begin_command(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY)
	put(&c, TPM_RH_ENDORSEMENT, 4)
	put_password(&c, t.endorsement_auth)
	put(&c, 4, 2) // the secret part: an empty password and no data
	put(&c, 0, 2)
	put(&c, 0, 2)
	template_public, _ := ek_template_public(template)
	put(&c, u64(len(template_public)), 2)
	append(&c, ..template_public[:])
	put(&c, 0, 2) // no outside information
	put(&c, 0, 4) // not tied to any registers

	r := transact(t, &c)
	handle = u32(take_number(&r, 4))
	take(&r, 4) // size of the parameters
	public = take_sized(&r)
	if !r.ok || len(public) == 0 {
		return 0, nil, false, auth_refused(r.code)
	}
	// Larger than any of the templates makes; no room for it in an
	// attestation.
	if len(public) > evidence.MAX_EK_PUBLIC {
		flush(t, handle)
		return 0, nil, false, false
	}
	return handle, clone_bytes(public), true, false
}

// The EK of `template` kept at its persistent handle, if one is there and
// is the key the template makes. Reading it needs no password.
persistent_ek :: proc(t: ^Tpm, template: Ek_Template) -> (public: []u8, ok: bool) {
	if template.persistent == 0 {
		return nil, false
	}
	c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_READ_PUBLIC)
	put(&c, u64(template.persistent), 4)
	r := transact(t, &c)
	public = take_sized(&r)
	// All but the key itself must be as the template says. A low-range
	// template starts the key from zeros of the key's size, so the sizes
	// are the same too.
	template_public, unique_size := ek_template_public(template)
	described := len(template_public) - unique_size
	if !r.ok || len(public) != len(template_public) || string(public[:described]) != string(template_public[:described]) {
		return nil, false
	}
	return clone_bytes(public), true
}

// The EK of `template`: the one kept in the TPM if there is one, which
// needs no password, or else made anew. `transient` says it is to be
// flushed after use.
endorsement_key :: proc(
	t: ^Tpm,
	template: Ek_Template,
) -> (
	handle: u32,
	public: []u8,
	transient: bool,
	ok: bool,
	refused: bool,
) {
	if public, ok = persistent_ek(t, template); ok {
		return template.persistent, public, false, true, false
	}
	handle, public, ok, refused = create_ek(t, template)
	return handle, public, ok, ok, refused
}

flush :: proc(t: ^Tpm, handle: u32) {
	c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT)
	put(&c, u64(handle), 4)
	transact(t, &c)
}

// The NV indices from `first` to `last` this TPM has.
nv_indices :: proc(t: ^Tpm, first, last: u32) -> [dynamic]u32 {
	found := make([dynamic]u32, context.temp_allocator)
	next := first
	for next <= last {
		c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY)
		put(&c, TPM_CAP_HANDLES, 4)
		put(&c, u64(next), 4)
		put(&c, u64(last - next + 1), 4)
		r := transact(t, &c)
		more := take_number(&r, 1)
		take(&r, 4) // the capability
		count := int(take_number(&r, 4))
		if !r.ok || count > 256 {
			break
		}
		highest := next
		for _ in 0 ..< count {
			index := u32(take_number(&r, 4))
			if !r.ok {
				return found
			}
			if index >= first && index <= last {
				append(&found, index)
			}
			highest = max(highest, index)
		}
		if more == 0 || count == 0 || highest >= last {
			break
		}
		next = highest + 1
	}
	return found
}

// The TCG vendor ID of the TPM's maker (TPM_PT_MANUFACTURER): four
// letters, as evidence.TPM_MANUFACTURER_AMD.
manufacturer :: proc(t: ^Tpm) -> (id: u32, ok: bool) {
	c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY)
	put(&c, TPM_CAP_TPM_PROPERTIES, 4)
	put(&c, TPM_PT_MANUFACTURER, 4)
	put(&c, 1, 4)
	r := transact(t, &c)
	take(&r, 1 + 4) // more, the capability
	count := take_number(&r, 4)
	property := take_number(&r, 4)
	id = u32(take_number(&r, 4))
	return id, r.ok && count == 1 && property == TPM_PT_MANUFACTURER
}

// How much the TPM reads from NV in one command.
nv_buffer_max :: proc(t: ^Tpm) -> int {
	c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY)
	put(&c, TPM_CAP_TPM_PROPERTIES, 4)
	put(&c, TPM_PT_NV_BUFFER_MAX, 4)
	put(&c, 1, 4)
	r := transact(t, &c)
	take(&r, 1 + 4) // more, the capability
	count := take_number(&r, 4)
	property := take_number(&r, 4)
	value := int(take_number(&r, 4))
	if !r.ok || count != 1 || property != TPM_PT_NV_BUFFER_MAX || value < 64 {
		return 512
	}
	return min(value, 1024)
}

// The contents of an NV index, read with an empty password through the
// index itself or the owner, whichever the index allows.
nv_read :: proc(t: ^Tpm, index: u32, chunk: int) -> (data: []u8, ok: bool) {
	c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_NV_READ_PUBLIC)
	put(&c, u64(index), 4)
	r := transact(t, &c)
	take(&r, 2) // size of the public area
	take(&r, 4 + 2) // the index, its name algorithm
	attributes := u32(take_number(&r, 4))
	take_sized(&r) // its policy
	size := int(take_number(&r, 2))
	if !r.ok || size == 0 || size > MAX_NV_SIZE {
		return nil, false
	}
	auth: u32
	switch {
	case attributes & TPMA_NV_AUTHREAD != 0:
		auth = index
	case attributes & TPMA_NV_OWNERREAD != 0:
		auth = TPM_RH_OWNER
	case:
		return nil, false
	}

	buffer := make([dynamic]u8, context.temp_allocator)
	for len(buffer) < size {
		want := min(chunk, size - len(buffer))
		c = begin_command(TPM_ST_SESSIONS, TPM_CC_NV_READ)
		put(&c, u64(auth), 4)
		put(&c, u64(index), 4)
		put_empty_password(&c)
		put(&c, u64(want), 2)
		put(&c, u64(len(buffer)), 2)
		r = transact(t, &c)
		take(&r, 4) // size of the parameters
		piece := take_sized(&r)
		if !r.ok || len(piece) != want {
			return nil, false
		}
		append(&buffer, ..piece)
	}
	return buffer[:], true
}

// Reads the EK certificates and the certificates of their chain, and makes
// the EKs lac has templates for. Done once; the answers do not change.
read_endorsement :: proc(t: ^Tpm) {
	e := &t.endorsement
	if e.read {
		return
	}
	e.read = true
	e.keys = make([dynamic]evidence.Ek)
	e.chain = make([dynamic][]u8)
	e.nv_present = make([dynamic]u32)

	chunk := nv_buffer_max(t)
	present := nv_indices(t, EK_NV_FIRST, EK_NV_LAST)
	for template in EK_TEMPLATES {
		has_certificate := false
		for index in present {
			has_certificate ||= index == template.nv_index
		}
		// Without a certificate in the TPM, an EK of the low range is
		// still worth making: its maker may hand the certificate out
		// elsewhere, by the key.
		if !has_certificate && template.high {
			continue
		}
		handle, public, transient, made, refused := endorsement_key(t, template)
		if !made {
			e.auth_refused ||= refused
			continue
		}
		if transient {
			flush(t, handle)
		}
		key := evidence.Ek {
			template = template.name,
			nv_index = template.nv_index,
			public   = public,
		}
		if has_certificate {
			if certificate, read := nv_read(t, template.nv_index, chunk); read {
				key.certificate = clone_bytes(certificate)
			}
		}
		append(&e.keys, key)
	}
	append(&e.nv_present, ..present[:])
	for index in nv_indices(t, EK_CHAIN_NV_FIRST, EK_CHAIN_NV_LAST) {
		if data, read := nv_read(t, index, chunk); read {
			for certificate in evidence.split_certificates(data) {
				append(&e.chain, clone_bytes(certificate))
			}
		}
	}
}

clone_bytes :: proc(data: []u8) -> []u8 {
	copy_ := make([]u8, len(data))
	copy(copy_, data)
	return copy_
}
