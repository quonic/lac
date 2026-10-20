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
 * usage: server <socket-path>
 */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd, peer;

	if (argc != 2) {
		fprintf(stderr, "usage: server <socket-path>\n");
		return 2;
	}
	strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
	unlink(argv[1]);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(fd, 16) < 0) {
		perror("server");
		return 1;
	}
	printf("listening pid=%d\n", getpid());
	fflush(stdout);
	for (;;) {
		peer = accept(fd, NULL, NULL);
		if (peer >= 0)
			close(peer);
	}
}
