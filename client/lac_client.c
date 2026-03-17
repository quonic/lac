// SPDX-License-Identifier: MPL-2.0
/*
 * The protocol is one request and one reply, each a single packet on a
 * SOCK_SEQPACKET unix socket:
 *
 *   -> "register"
 *   <- "ok <session id in decimal>"   or   "error <reason>"
 *
 * lacd identifies the caller from the socket itself, so the request carries
 * no process id.
 */
#define _GNU_SOURCE
#include "lac_client.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int lac_register(const char *socket_path, uint64_t *session)
{
	static const char request[] = "register";
	struct timeval timeout = { .tv_sec = 2 };
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char reply[64];
	char *end;
	ssize_t n;
	int err;
	int fd;

	if (!socket_path)
		socket_path = LAC_DEFAULT_SOCKET;
	if (strlen(socket_path) >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;
	strcpy(addr.sun_path, socket_path);

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    send(fd, request, sizeof(request) - 1, MSG_NOSIGNAL) < 0 ||
	    (n = recv(fd, reply, sizeof(reply) - 1, 0)) < 0) {
		err = -errno;
		close(fd);
		return err;
	}
	close(fd);
	reply[n] = '\0';

	if (strncmp(reply, "ok ", 3) != 0)
		return -EPROTO;
	errno = 0;
	*session = strtoull(reply + 3, &end, 10);
	if (errno || end == reply + 3 || *end != '\0' || *session == 0)
		return -EPROTO;
	return 0;
}
