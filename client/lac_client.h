/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Client side of lac, for a game to build into itself. It has no
 * dependencies beyond libc.
 */
#ifndef LAC_CLIENT_H
#define LAC_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LAC_DEFAULT_SOCKET "/run/lac/lacd.sock"

/*
 * Registers the calling process with lacd. From then on, access to this
 * process, and to every thread and process it starts afterwards, is reported.
 * Registration lasts until those processes exit. Registering again returns
 * the same session.
 *
 * socket_path is where lacd listens; NULL stands for what the environment
 * variable LAC_SOCKET says, or else LAC_DEFAULT_SOCKET, and is what a game
 * should pass. On success returns 0 and
 * stores the session id in *session; on failure returns a negative errno
 * value: -EUSERS if lacd already has as many sessions as it allows (64),
 * -EDQUOT if the user the calling process runs as already has as many as
 * one user may have (8). A session lasts as long as any of its processes,
 * so either clears only when sessions end. Never blocks for more than about
 * two seconds.
 */
int lac_register(const char *socket_path, uint64_t *session);

/* Large enough for any reply to lac_report(), lac_attest(),
 * lac_event_log(), lac_event_log_of(), lac_certificates() or
 * lac_activate(). */
#define LAC_REPLY_MAX 65536

/*
 * Fetches the records lacd has for this process's session that come after
 * record number `after` (0 for the beginning), with lacd's signed statement
 * about them. The reply is text for whoever judges the session, to be passed
 * on unchanged; lac-verify checks it.
 *
 * `nonce` comes from that judge too: 1 to 64 lower-case hex digits, new for
 * every request, which is what shows them that the reply is fresh.
 *
 * One reply holds a limited number of records. The statement in it says
 * which was the last one and which is the latest there is; call again with
 * `after` set to the former until the two are equal.
 *
 * Returns the length of the reply stored in `reply`, which is also
 * NUL-terminated, or a negative errno value: -EPERM if this process is not
 * registered, -EINVAL if lacd rejected the request, -EMSGSIZE if `size` is
 * too small (LAC_REPLY_MAX always suffices).
 */
long lac_report(const char *socket_path, uint64_t after, const char *nonce,
		char *reply, size_t size);

/*
 * Fetches a statement from the machine's TPM that ties the key lacd signs
 * with to the state the machine booted into. Arguments and result are as for
 * lac_report(). Returns -ENODEV if the machine has no usable TPM and -EBUSY
 * if lacd was asked too soon after the last time, or while the TPM was still
 * busy with another request, in which case wait a second. This can take
 * several seconds on a slow TPM.
 */
long lac_attest(const char *socket_path, const char *nonce, char *reply,
		size_t size);

/*
 * Fetches a piece of the TPM event log: the list of what the firmware and
 * boot loader measured, which the judge replays against an attestation to
 * learn what the machine booted. The reply is one line of text for the
 * judge, to be passed on unchanged with the other pieces; lac-verify puts
 * them together.
 *
 * `offset` is 0 for the first piece. The reply says where the piece starts
 * ("offset"), how long the whole log is ("size"), and carries the piece in
 * hex ("data"); call again with `offset` past the end of the piece until it
 * reaches the size. "lac eventlog" does this and prints every piece.
 *
 * Returns as lac_report() does, and -ENOENT if the machine has no event log.
 */
long lac_event_log(const char *socket_path, uint64_t offset, char *reply,
		   size_t size);

/*
 * The same for one of the logs of what was measured after boot, which
 * explain more of the registers; `log` is "systemd" (what systemd measured:
 * boot phases, the machine ID, file systems) or "ima" (the files the
 * kernel's IMA measured), or "firmware" for what lac_event_log() fetches.
 * These grow while the machine runs; an attestation says how large each was
 * when it was made ("logs"), which is what the judge needs, and the reply's
 * "size" is how large it is now. Call again until `offset` reaches the
 * reply's size, as for lac_event_log().
 *
 * Returns as lac_event_log() does, and -EACCES if the machine's owner has
 * not allowed lacd to hand out the log (IMA's lists every file the kernel
 * measured, for every user), -EFBIG if it is too large to hand out.
 */
long lac_event_log_of(const char *socket_path, const char *log,
		      uint64_t offset, char *reply, size_t size);

/*
 * Fetches a piece of one of the lists of certificates that the judge checks
 * the TPM's endorsement key against, and that do not fit in an attestation:
 * `list` is "chain" (further certificates the TPM holds, above its EK
 * certificate), "supplied" (EK certificates the machine keeps outside the
 * TPM, as for a firmware TPM) or "supplied_chain" (further certificates of
 * their chain). Nothing vouches for them; the judge checks them, and
 * lac-verify puts the pieces together. Fetch them after lac_attest(): they
 * are what lacd read for the latest attestation.
 *
 * As for lac_event_log(), `offset` is 0 for the first piece, and the reply
 * says where the piece starts ("offset"), how long the whole list is
 * ("size"), and carries the piece in hex ("data"); call again with `offset`
 * past the end of the piece until it reaches the size. A list with nothing
 * in it is one piece of size 0. "lac certificates" fetches every list and
 * prints every piece.
 *
 * lacd reads the machine's lists again at every attestation, so a list can
 * change between two of its pieces. This fetches one piece and does not
 * notice: the caller checks that every piece of a list names the same
 * "size" and "sha256", and if one does not, or a later piece's call returns
 * -EINVAL because the list became shorter, fetches the list again from
 * offset 0. "lac certificates" does this.
 *
 * Returns as lac_report() does, and -EBUSY if lacd has not read the list
 * yet, just after it starts, in which case wait a second.
 */
long lac_certificates(const char *socket_path, const char *list,
		      uint64_t offset, char *reply, size_t size);

/* The longest challenge lac_activate() takes, in hex digits. */
#define LAC_CHALLENGE_MAX 1536

/*
 * Has the TPM answer a challenge from the judge, which shows the judge that
 * the TPM that signs attestations is the one its maker's certificate is for.
 * `challenge` is hex the judge made (lac-verify challenge) for this machine's
 * TPM; the reply is one line of text for the judge, to be passed on
 * unchanged. lacd asks the TPM at most once a second, for this and
 * lac_attest() together.
 *
 * Returns as lac_attest() does, and -ENOKEY if the challenge is for a kind of
 * endorsement key lacd does not make, -EKEYREJECTED if the TPM refused it:
 * it was made for another TPM, or for another of this TPM's keys, and
 * -EACCES if the TPM wants the endorsement hierarchy's password, which the
 * machine's owner set and did not give lacd.
 */
long lac_activate(const char *socket_path, const char *challenge, char *reply,
		  size_t size);

#ifdef __cplusplus
}
#endif

#endif
