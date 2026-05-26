// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: performs one cross-process access against a target, the way
 * an external cheat would. Run it only inside the test VM (make vm-test).
 *
 *   poke vmread  <pid>   process_vm_readv of 8 bytes
 *   poke procmem <pid>   open /proc/<pid>/mem
 *   poke ptrace  <pid>   PTRACE_SEIZE, then detach
 *
 * A fourth argument "linger" keeps it alive for a second afterwards; without
 * it, it exits at once, as a helper process started only to do the access
 * would.
 *
 * It can also stand in for a process trying to keep games from registering:
 *
 *   poke idle <socket>   hold 200 connections to lacd open without sending
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static unsigned long first_mapping(pid_t pid)
{
	char path[64];
	unsigned long start = 0;
	FILE *maps;

	snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	maps = fopen(path, "r");
	if (!maps || fscanf(maps, "%lx-", &start) != 1) {
		perror(path);
		exit(1);
	}
	fclose(maps);
	return start;
}

static int do_vmread(pid_t pid)
{
	char buf[8];
	struct iovec local = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct iovec remote = { .iov_base = (void *)first_mapping(pid),
				.iov_len = sizeof(buf) };

	if (process_vm_readv(pid, &local, 1, &remote, 1, 0) < 0) {
		perror("process_vm_readv");
		return 1;
	}
	return 0;
}

static int do_procmem(pid_t pid)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/mem", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		perror(path);
		return 1;
	}
	close(fd);
	return 0;
}

static int do_ptrace(pid_t pid)
{
	if (ptrace(PTRACE_SEIZE, pid, 0, 0) < 0) {
		perror("PTRACE_SEIZE");
		return 1;
	}
	if (ptrace(PTRACE_DETACH, pid, 0, 0) < 0 && errno != ESRCH) {
		perror("PTRACE_DETACH");
		return 1;
	}
	return 0;
}

static int do_idle(const char *socket_path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int i, fd;

	strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);
	for (i = 0; i < 200; i++) {
		fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
		if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			perror("connect");
			return 1;
		}
	}
	printf("idle\n");
	fflush(stdout);
	pause();
	return 0;
}

int main(int argc, char **argv)
{
	int linger, status;
	pid_t pid;

	if (argc == 3 && !strcmp(argv[1], "idle"))
		return do_idle(argv[2]);
	linger = argc == 4 && !strcmp(argv[3], "linger");
	if ((argc != 3 && !linger) || (pid = atoi(argv[2])) <= 0) {
		fprintf(stderr, "usage: poke vmread|procmem|ptrace <pid> [linger]\n"
				"       poke idle <socket>\n");
		return 2;
	}
	if (!strcmp(argv[1], "vmread")) {
		status = do_vmread(pid);
	} else if (!strcmp(argv[1], "procmem")) {
		status = do_procmem(pid);
	} else if (!strcmp(argv[1], "ptrace")) {
		status = do_ptrace(pid);
	} else {
		fprintf(stderr, "poke: unknown action: %s\n", argv[1]);
		return 2;
	}
	if (linger)
		sleep(1);
	return status;
}
