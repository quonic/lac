// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

// Has the TPM give back the secret of a challenge a receiver made with
// evidence.make_credential, which it can only if it holds the EK the
// challenge was made for and the AK it names. Why that matters is in
// evidence/credential.odin.

import "core:crypto"

import "../evidence"

TPM_CC_ACTIVATE_CREDENTIAL :: 0x0147
TPM_CC_START_AUTH_SESSION :: 0x0176
TPM_CC_POLICY_SECRET :: 0x0151
TPM_SE_POLICY :: 0x01

// Why an activation failed.
Activation_Problem :: enum {
	None,
	// The challenge is for an EK this TPM does not make.
	Unknown_Ek,
	// The TPM refused it: it was made for another EK or another AK, or was
	// changed on the way.
	Refused,
	// The endorsement hierarchy has a password, and lacd was not given it
	// (or was given another).
	Auth_Required,
	// The TPM could not be asked.
	Failed,
}

// A policy session that has satisfied the low-range EKs' policy: that whoever
// uses the EK knows the endorsement hierarchy's password, which is empty
// unless the machine's owner set one.
@(private = "file")
endorsement_policy_session :: proc(t: ^Tpm) -> (session: u32, problem: Activation_Problem) {
	nonce: [32]u8
	crypto.rand_bytes(nonce[:])
	c := begin_command(TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION)
	put(&c, TPM_RH_NULL, 4) // not salted
	put(&c, TPM_RH_NULL, 4) // not bound
	put(&c, len(nonce), 2)
	append(&c, ..nonce[:])
	put(&c, 0, 2) // no salt
	put(&c, TPM_SE_POLICY, 1)
	put(&c, TPM_ALG_NULL, 2) // no parameter encryption
	put(&c, evidence.TPM_ALG_SHA256, 2)
	r := transact(t, &c)
	session = u32(take_number(&r, 4))
	if !r.ok {
		return 0, .Failed
	}

	c = begin_command(TPM_ST_SESSIONS, TPM_CC_POLICY_SECRET)
	put(&c, TPM_RH_ENDORSEMENT, 4)
	put(&c, u64(session), 4)
	put_password(&c, t.endorsement_auth)
	put(&c, 0, 2) // no nonce from the TPM
	put(&c, 0, 2) // no command parameters
	put(&c, 0, 2) // no policy reference
	put(&c, 0, 4) // does not expire
	if r = transact(t, &c); !r.ok {
		flush(t, session)
		return 0, .Auth_Required if auth_refused(r.code) else .Failed
	}
	return session, .None
}

activate_credential :: proc(t: ^Tpm, challenge: evidence.Challenge, allocator := context.allocator) -> (secret: []u8, problem: Activation_Problem) {
	template: Ek_Template
	for candidate in EK_TEMPLATES {
		if candidate.nv_index == challenge.nv_index {
			template = candidate
		}
	}
	if template.name == "" {
		return nil, .Unknown_Ek
	}
	ek, _, transient, made, refused := endorsement_key(t, template)
	if !made {
		return nil, .Auth_Required if refused else .Unknown_Ek
	}
	defer if transient {
		flush(t, ek)
	}

	// The high-range EKs can be used with their empty password.
	session := u32(TPM_RS_PW)
	if !template.high {
		if session, problem = endorsement_policy_session(t); problem != .None {
			return nil, problem
		}
	}
	// The session is used up by the command if it succeeds; not if it
	// fails.
	defer if session != TPM_RS_PW && problem != .None {
		flush(t, session)
	}

	c := begin_command(TPM_ST_SESSIONS, TPM_CC_ACTIVATE_CREDENTIAL)
	put(&c, u64(t.key_handle), 4)
	put(&c, u64(ek), 4)
	put(&c, 2 * 9, 4) // two authorisations
	put(&c, TPM_RS_PW, 4) // the AK's, by its empty password
	put(&c, 0, 2)
	put(&c, 0, 1)
	put(&c, 0, 2)
	put(&c, u64(session), 4) // the EK's
	put(&c, 0, 2) // no nonce
	put(&c, 0, 1) // the session ends with the command
	put(&c, 0, 2) // no password or HMAC
	append(&c, ..challenge.credential)
	append(&c, ..challenge.encrypted_seed)
	r := transact(t, &c)
	take(&r, 4) // size of the parameters
	given := take_sized(&r)
	if !r.ok {
		return nil, .Refused
	}
	secret = make([]u8, len(given), allocator)
	copy(secret, given)
	return secret, .None
}
