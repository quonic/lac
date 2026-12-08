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
 *   - maps <brief> as executable and unmaps it at once
 *   - the same with <brief-deleted>, then deletes it
 *   - the same with <brief-changed>, then appends to it
 *   - maps <kept> as executable and leaves it mapped, without running it,
 *     for others to write to
 *
 * usage: game <socket-path> [<plugin> <vanishing-plugin> <device>
 *                            <brief> <brief-deleted> <brief-changed> <kept>]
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

/* Gone again long before lacd looks at the process's mappings. */
static int map_briefly(const char *path)
{
	void *code;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		perror(path);
		return -1;
	}
	code = mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
	close(fd);
	if (code == MAP_FAILED) {
		perror(path);
		return -1;
	}
	munmap(code, PAGE);
	return 0;
}

static int map_and_keep(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0 ||
	    mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED) {
		perror(path);
		return -1;
	}
	close(fd);
	return 0;
}

static int map_briefly_and_change(const char *brief, const char *deleted,
				  const char *changed)
{
	int fd;

	if (map_briefly(brief) < 0 || map_briefly(deleted) < 0 ||
	    map_briefly(changed) < 0)
		return -1;
	if (unlink(deleted) < 0) {
		perror("unlink");
		return -1;
	}
	fd = open(changed, O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0 || write(fd, "x", 1) != 1) {
		perror(changed);
		return -1;
	}
	close(fd);
	return 0;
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

	if (argc != 2 && argc != 9) {
		fprintf(stderr, "usage: game <socket-path> [<plugin> <vanishing-plugin> <device> "
			"<brief> <brief-deleted> <brief-changed> <kept>]\n");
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

	if (argc == 9 && (gain_executable_memory(argv[2], argv[3], argv[4]) < 0 ||
			  map_briefly_and_change(argv[5], argv[6], argv[7]) < 0 ||
			  map_and_keep(argv[8]) < 0))
		return 1;

	pause();
	return 0;
}
