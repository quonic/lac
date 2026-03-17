// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: stands in for a game. It starts one thread, registers with
 * lacd, then starts a child process that keeps running this program (and
 * opens the parent's /proc/<pid>/mem once, as a crash handler might) and one
 * that execs sleep. It prints
 *
 *   session=<id> pid=<pid> early_tid=<tid> forked=<pid> execed=<pid>
 *
 * and waits to be killed.
 *
 * usage: game <socket-path>
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>

#include "lac_client.h"

static pid_t early_tid;

static void *early_thread(void *arg)
{
	early_tid = syscall(SYS_gettid);
	pause();
	return arg;
}

int main(int argc, char **argv)
{
	uint64_t session;
	pthread_t thread;
	pid_t forked, execed;
	int err;

	if (argc != 2) {
		fprintf(stderr, "usage: game <socket-path>\n");
		return 2;
	}

	/* A thread that exists before registration. */
	if (pthread_create(&thread, NULL, early_thread, NULL) != 0) {
		perror("pthread_create");
		return 1;
	}
	while (!early_tid)
		usleep(1000);

	err = lac_register(argv[1], &session);
	if (err) {
		fprintf(stderr, "game: lac_register: %s\n", strerror(-err));
		return 1;
	}

	forked = fork();
	if (forked == 0) {
		char path[64];
		int fd;

		prctl(PR_SET_PDEATHSIG, SIGKILL);
		snprintf(path, sizeof(path), "/proc/%d/mem", getppid());
		fd = open(path, O_RDONLY);
		if (fd >= 0)
			close(fd);
		pause();
		_exit(0);
	}
	execed = fork();
	if (execed == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		execlp("sleep", "sleep", "300", (char *)NULL);
		_exit(127);
	}
	if (forked < 0 || execed < 0) {
		perror("fork");
		return 1;
	}

	printf("session=%llu pid=%d early_tid=%d forked=%d execed=%d\n",
	       (unsigned long long)session, getpid(), early_tid, forked, execed);
	fflush(stdout);

	pause();
	return 0;
}
