// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: a process that others talk to over a unix socket, as the
 * processes of a game under Wine talk to its server. It listens, prints
 *
 *   listening pid=<pid>
 *
 * and takes connections until it is killed. It does not register; it is
 * meant to be started by something that has, such as "lac run".
 *
 * Given lacd's socket, it registers itself after it has started listening,
 * as a game that builds in the client library does, and then prints
 *
 *   registered session=<id>
 *
 * With "dgram" it receives datagrams instead.
 *
 * usage: server [dgram] <socket-path> [<lacd-socket>]
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "lac_client.h"

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int dgram = argc > 1 && !strcmp(argv[1], "dgram");
	uint64_t session;
	char buf[64];
	int fd, peer, rc;

	argv += dgram;
	argc -= dgram;
	if (argc != 2 && argc != 3) {
		fprintf(stderr, "usage: server [dgram] <socket-path> [<lacd-socket>]\n");
		return 2;
	}
	strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
	unlink(argv[1]);
	fd = socket(AF_UNIX, (dgram ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    (!dgram && listen(fd, 16) < 0)) {
		perror("server");
		return 1;
	}
	printf("listening pid=%d\n", getpid());
	fflush(stdout);
	if (argc == 3) {
		rc = lac_register(argv[2], &session);
		if (rc < 0) {
			fprintf(stderr, "server: register: %s\n", strerror(-rc));
			return 1;
		}
		printf("registered session=%" PRIu64 "\n", session);
		fflush(stdout);
	}
	for (;;) {
		if (dgram) {
			recv(fd, buf, sizeof(buf), 0);
			continue;
		}
		peer = accept(fd, NULL, NULL);
		if (peer >= 0)
			close(peer);
	}
}
