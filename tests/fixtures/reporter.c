// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: a game that passes on what lacd has about it. It registers,
 * prints
 *
 *   session=<id> pid=<pid>
 *
 * and then does what it is told on standard input, one line at a time:
 *
 *   report <after> <nonce> <file>   store lac_report()'s reply in <file>
 *   attest <nonce> <file>           store lac_attest()'s reply in <file>
 *   eventlog <offset> <file>        store lac_event_log()'s reply in <file>
 *   eventlog <log> <offset> <file>  store lac_event_log_of()'s reply in <file>
 *   certificates <list> <offset> <file>
 *                                   store lac_certificates()'s reply in <file>
 *   activate <challenge> <file>     store lac_activate()'s reply in <file>
 *
 * answering each with "ok <bytes>" or "failed <errno name>".
 *
 * With "unregistered" it skips registering, to show that lacd then refuses.
 *
 * usage: reporter <socket-path> [unregistered]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lac_client.h"

static char reply[LAC_REPLY_MAX];

static void answer(long n, const char *file)
{
	FILE *out;

	if (n < 0) {
		printf("failed %s\n", strerrorname_np(-n));
		return;
	}
	out = fopen(file, "w");
	if (!out || fwrite(reply, 1, n, out) != (size_t)n || fclose(out) != 0) {
		printf("failed to write %s\n", file);
		return;
	}
	printf("ok %ld\n", n);
}

int main(int argc, char **argv)
{
	char line[LAC_CHALLENGE_MAX + 512], nonce[128], file[256], log[16];
	char list[16];
	static char challenge[LAC_CHALLENGE_MAX + 2];
	uint64_t session = 0, after, offset;
	int err;

	if (argc != 2 && !(argc == 3 && !strcmp(argv[2], "unregistered"))) {
		fprintf(stderr, "usage: reporter <socket-path> [unregistered]\n");
		return 2;
	}
	err = argc == 2 ? lac_register(argv[1], &session) : 0;
	if (err) {
		fprintf(stderr, "reporter: lac_register: %s\n", strerrorname_np(-err));
		return 1;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("session=%" PRIu64 " pid=%d\n", session, getpid());

	while (fgets(line, sizeof(line), stdin)) {
		if (sscanf(line, "report %" SCNu64 " %127s %255s", &after, nonce, file) == 3)
			answer(lac_report(argv[1], after, nonce, reply, sizeof(reply)), file);
		else if (sscanf(line, "attest %127s %255s", nonce, file) == 2)
			answer(lac_attest(argv[1], nonce, reply, sizeof(reply)), file);
		else if (sscanf(line, "eventlog %" SCNu64 " %255s", &offset, file) == 2)
			answer(lac_event_log(argv[1], offset, reply, sizeof(reply)), file);
		else if (sscanf(line, "eventlog %15s %" SCNu64 " %255s", log, &offset, file) == 3)
			answer(lac_event_log_of(argv[1], log, offset, reply, sizeof(reply)), file);
		else if (sscanf(line, "certificates %15s %" SCNu64 " %255s", list, &offset, file) == 3)
			answer(lac_certificates(argv[1], list, offset, reply, sizeof(reply)), file);
		else if (sscanf(line, "activate %1537s %255s", challenge, file) == 2)
			answer(lac_activate(argv[1], challenge, reply, sizeof(reply)), file);
		else
			printf("failed to understand\n");
	}
	return 0;
}
