// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: stands in for lacd, and answers "certificates <list>
 * <offset>" with a list that changes between its pieces, as a list of the
 * machine's does when an attestation comes between two of them. The list is
 * 4 bytes, sent in two pieces of 2; it changes each time a piece past the
 * first is asked for, `changes` times, and then stays as it is. Its
 * "sha256" is not a digest, only different for each version of the list.
 * It prints
 *
 *   listening
 *
 * and answers until it is killed.
 *
 * usage: changing <socket-path> <changes>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define SIZE 4
#define PIECE 2

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: changing <socket-path> <changes>\n");
		return 2;
	}
	int changes = atoi(argv[2]);
	int version = 0;

	int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
	unlink(argv[1]);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(fd, 8) < 0) {
		perror("changing: listen");
		return 1;
	}
	printf("listening\n");
	fflush(stdout);

	for (;;) {
		int conn = accept(fd, NULL, NULL);
		if (conn < 0)
			continue;
		char request[256], list[32], reply[512];
		ssize_t n = recv(conn, request, sizeof(request) - 1, 0);
		unsigned offset;
		if (n <= 0) {
			close(conn);
			continue;
		}
		request[n] = '\0';
		if (sscanf(request, "certificates %31s %u", list, &offset) != 2 ||
		    offset >= SIZE || offset % PIECE != 0) {
			snprintf(reply, sizeof(reply), "error bad request");
		} else {
			if (offset > 0 && changes > 0) {
				version++;
				changes--;
			}
			char digest[65], data[2 * PIECE + 1];
			memset(digest, '0' + version % 10, 64);
			digest[64] = '\0';
			for (int i = 0; i < PIECE; i++)
				snprintf(data + 2 * i, 3, "%02x", version & 0xff);
			snprintf(reply, sizeof(reply),
				 "{\"type\":\"certificates\",\"version\":1,\"list\":\"%s\",\"offset\":%u,"
				 "\"size\":%d,\"sha256\":\"%s\",\"data\":\"%s\"}\n",
				 list, offset, SIZE, digest, data);
		}
		send(conn, reply, strlen(reply), MSG_NOSIGNAL);
		close(conn);
	}
}
