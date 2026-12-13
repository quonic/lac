// SPDX-License-Identifier: MPL-2.0
/*
 * The protocol is one request and one reply, each a single packet on a
 * SOCK_SEQPACKET unix socket:
 *
 *   -> "register"
 *   <- "ok <session id in decimal>"
 *
 *   -> "report <record number in decimal> <nonce>"
 *   <- records, a statement and a signature, one per line
 *
 *   -> "attest <nonce>"
 *   <- an attestation record, on one line
 *
 *   -> "eventlog [<log>] <byte offset in decimal>"
 *   <- a piece of an event log, on one line; the log is "firmware",
 *      "systemd" or "ima", and "firmware" if not named
 *
 *   -> "certificates <list> <byte offset in decimal>"
 *   <- a piece of a list of certificates, on one line; the list is
 *      "chain", "supplied" or "supplied_chain"
 *
 *   -> "activate <challenge in hex>"
 *   <- the TPM's answer, on one line
 *
 * or, in reply to any of them, "error <reason>". lacd identifies the caller
 * from the socket itself, so no request carries a process id.
 */
#define _GNU_SOURCE
#include "lac_client.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define ERROR_PREFIX "error "

static const struct {
	const char *reason;
	int error;
} errors[] = {
	{ "not registered", EPERM },
	{ "too many sessions", EUSERS },
	{ "too many sessions for this user", EDQUOT },
	{ "bad request", EINVAL },
	{ "no such record", EINVAL },
	{ "busy", EBUSY },
	{ "no tpm", ENODEV },
	{ "tpm failed", EIO },
	{ "no event log", ENOENT },
	{ "withheld", EACCES },
	{ "too large", EFBIG },
	{ "unknown ek", ENOKEY },
	{ "refused", EKEYREJECTED },
	{ "endorsement auth required", EACCES },
};

/*
 * Sends one request and stores the NUL-terminated reply. Returns the
 * reply's length or a negative errno value.
 */
static long transact(const char *socket_path, const char *request,
		     char *reply, size_t size, int timeout_seconds)
{
	struct timeval timeout = { .tv_sec = timeout_seconds };
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	const char *reason;
	size_t i;
	ssize_t n;
	int err;
	int fd;

	if (!socket_path)
		socket_path = getenv("LAC_SOCKET");
	if (!socket_path || !*socket_path)
		socket_path = LAC_DEFAULT_SOCKET;
	if (strlen(socket_path) >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;
	strcpy(addr.sun_path, socket_path);
	if (size < 2)
		return -EMSGSIZE;

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	/* MSG_TRUNC makes recv report the packet's full length. */
	if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    send(fd, request, strlen(request), MSG_NOSIGNAL) < 0 ||
	    (n = recv(fd, reply, size - 1, MSG_TRUNC)) < 0) {
		err = -errno;
		close(fd);
		return err;
	}
	close(fd);
	if ((size_t)n > size - 1)
		return -EMSGSIZE;
	/* lacd closes without replying if it could not make sense of us. */
	if (n == 0)
		return -EPROTO;
	reply[n] = '\0';

	if (strncmp(reply, ERROR_PREFIX, strlen(ERROR_PREFIX)) != 0)
		return n;
	reason = reply + strlen(ERROR_PREFIX);
	for (i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		if (!strcmp(reason, errors[i].reason))
			return -errors[i].error;
	}
	return -EPROTO;
}

int lac_register(const char *socket_path, uint64_t *session)
{
	char reply[64];
	char *end;
	long n;

	n = transact(socket_path, "register", reply, sizeof(reply), 2);
	if (n < 0)
		return n;
	if (strncmp(reply, "ok ", 3) != 0)
		return -EPROTO;
	errno = 0;
	*session = strtoull(reply + 3, &end, 10);
	if (errno || end == reply + 3 || *end != '\0' || *session == 0)
		return -EPROTO;
	return 0;
}

long lac_report(const char *socket_path, uint64_t after, const char *nonce,
		char *reply, size_t size)
{
	char request[128];

	if (snprintf(request, sizeof(request), "report %" PRIu64 " %s", after,
		     nonce) >= (int)sizeof(request))
		return -EINVAL;
	return transact(socket_path, request, reply, size, 2);
}

long lac_attest(const char *socket_path, const char *nonce, char *reply,
		size_t size)
{
	char request[128];

	if (snprintf(request, sizeof(request), "attest %s", nonce) >=
	    (int)sizeof(request))
		return -EINVAL;
	return transact(socket_path, request, reply, size, 10);
}

long lac_event_log(const char *socket_path, uint64_t offset, char *reply,
		   size_t size)
{
	return lac_event_log_of(socket_path, "firmware", offset, reply, size);
}

long lac_event_log_of(const char *socket_path, const char *log,
		      uint64_t offset, char *reply, size_t size)
{
	char request[128];

	if (strcmp(log, "firmware") != 0 && strcmp(log, "systemd") != 0 &&
	    strcmp(log, "ima") != 0)
		return -EINVAL;
	if (snprintf(request, sizeof(request), "eventlog %s %" PRIu64, log,
		     offset) >= (int)sizeof(request))
		return -EINVAL;
	return transact(socket_path, request, reply, size, 2);
}

long lac_certificates(const char *socket_path, const char *list,
		      uint64_t offset, char *reply, size_t size)
{
	char request[128];

	if (strcmp(list, "chain") != 0 && strcmp(list, "supplied") != 0 &&
	    strcmp(list, "supplied_chain") != 0)
		return -EINVAL;
	if (snprintf(request, sizeof(request), "certificates %s %" PRIu64,
		     list, offset) >= (int)sizeof(request))
		return -EINVAL;
	return transact(socket_path, request, reply, size, 2);
}

long lac_activate(const char *socket_path, const char *challenge, char *reply,
		  size_t size)
{
	char request[LAC_CHALLENGE_MAX + 16];

	if (snprintf(request, sizeof(request), "activate %s", challenge) >=
	    (int)sizeof(request))
		return -EINVAL;
	return transact(socket_path, request, reply, size, 10);
}
