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
 * Given two libraries and a device node, it then also gains executable memory
 * in each way lac tells apart:
 *
 *   - loads <plugin>
 *   - loads <vanishing-plugin> and deletes the file
 *   - writes to fresh memory and then makes it executable
 *   - a little later, maps memory that is writable and executable at once
 *   - maps a file that only ever existed in memory as executable
 *   - maps <device> as executable
 *
 * usage: game <socket-path> [<plugin> <vanishing-plugin> <device>]
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "lac_client.h"

#define PAGE 4096

static pid_t early_tid;

static void *early_thread(void *arg)
{
	early_tid = syscall(SYS_gettid);
	pause();
	return arg;
}

static int gain_executable_memory(const char *plugin, const char *vanishing,
				  const char *device)
{
	void *code;
	int fd;

	if (!dlopen(plugin, RTLD_NOW) || !dlopen(vanishing, RTLD_NOW)) {
		fprintf(stderr, "game: dlopen: %s\n", dlerror());
		return -1;
	}
	if (unlink(vanishing) < 0) {
		perror("unlink");
		return -1;
	}

	code = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (code == MAP_FAILED || mprotect(code, PAGE, PROT_READ | PROT_EXEC) < 0) {
		perror("mprotect");
		return -1;
	}

	/* Close enough to the previous change that its event is suppressed. */
	usleep(300 * 1000);
	if (mmap(NULL, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED) {
		perror("mmap rwx");
		return -1;
	}

	fd = memfd_create("lac-test", MFD_CLOEXEC);
	if (fd < 0 || ftruncate(fd, PAGE) < 0 ||
	    mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED) {
		perror("memfd");
		return -1;
	}

	fd = open(device, O_RDONLY);
	if (fd < 0 ||
	    mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED) {
		perror(device);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	uint64_t session;
	pthread_t thread;
	pid_t forked, execed;
	int err;

	if (argc != 2 && argc != 5) {
		fprintf(stderr, "usage: game <socket-path> [<plugin> <vanishing-plugin> <device>]\n");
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

	if (argc == 5 && gain_executable_memory(argv[2], argv[3], argv[4]) < 0)
		return 1;

	pause();
	return 0;
}
