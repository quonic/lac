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
 * Watching a process through the performance-monitoring interface, which
 * root can do without the access check the actions above run into:
 *
 *   poke perf   <pid>    count the context switches of <pid>
 *   poke watch  <pid>    hardware breakpoint on a write to <pid>'s memory
 *   poke uprobe <file>   user-space probe at the start of <file>
 *
 * Watching every process at once instead, with an event on each CPU, as a
 * profiler does: "regs" samples user registers and the user stack, "count"
 * only counts. With "hold" it keeps the events open until it is killed.
 *
 *   poke perf-cpu regs|count [hold]
 *
 * Loading a kernel module from memory, as a loader that leaves no file behind
 * would. With a decoy, it first offers the kernel that file, which must not
 * be a module:
 *
 *   poke initmod <module> [<decoy>]
 *
 * Joining a game's own server from outside, as a program does that has the
 * server reach into the game for it. It connects twice, to show that a
 * process is reported once:
 *
 *   poke connect <socket>
 *
 * It can also stand in for a process trying to keep games from registering:
 *
 *   poke idle <socket>   hold 200 connections to lacd open without sending
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

static int open_perf_event(struct perf_event_attr *attr, pid_t pid, int cpu)
{
	int fd;

	attr->size = sizeof(*attr);
	fd = syscall(SYS_perf_event_open, attr, pid, cpu, -1, PERF_FLAG_FD_CLOEXEC);
	if (fd < 0) {
		perror("perf_event_open");
		return 1;
	}
	close(fd);
	return 0;
}

static int do_perf(pid_t pid)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_SOFTWARE,
		.config = PERF_COUNT_SW_CONTEXT_SWITCHES,
	};

	return open_perf_event(&attr, pid, -1);
}

static int do_watch(pid_t pid)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_BREAKPOINT,
		.bp_type = HW_BREAKPOINT_W,
		.bp_addr = first_mapping(pid),
		.bp_len = HW_BREAKPOINT_LEN_8,
	};

	return open_perf_event(&attr, pid, -1);
}

static int do_uprobe(const char *path)
{
	struct perf_event_attr attr = {
		.uprobe_path = (uintptr_t)path,
		.probe_offset = 0,
	};
	FILE *type;

	type = fopen("/sys/bus/event_source/devices/uprobe/type", "r");
	if (!type || fscanf(type, "%u", &attr.type) != 1) {
		perror("uprobe type");
		return 1;
	}
	fclose(type);
	return open_perf_event(&attr, -1, 0);
}

static int do_perf_cpu(const char *what, int hold)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_SOFTWARE,
		.config = PERF_COUNT_SW_CPU_CLOCK,
		.size = sizeof(attr),
		.disabled = 1,
	};
	long cpu, cpus = sysconf(_SC_NPROCESSORS_ONLN);

	if (!strcmp(what, "regs")) {
		attr.sample_period = 1000000;
		attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER;
		attr.sample_regs_user = 1;
		attr.sample_stack_user = 4096;
	} else if (strcmp(what, "count")) {
		fprintf(stderr, "poke: unknown kind of event: %s\n", what);
		return 2;
	}
	/* All open at once, as a profiler has them. */
	for (cpu = 0; cpu < cpus; cpu++) {
		if (syscall(SYS_perf_event_open, &attr, -1, (int)cpu, -1, PERF_FLAG_FD_CLOEXEC) < 0) {
			perror("perf_event_open");
			return 1;
		}
	}
	if (hold) {
		printf("holding\n");
		fflush(stdout);
		pause();
	}
	return 0;
}

static int do_initmod(const char *module, const char *decoy)
{
	struct stat st;
	void *image;
	int fd;

	if (decoy) {
		fd = open(decoy, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			perror(decoy);
			return 1;
		}
		if (syscall(SYS_finit_module, fd, "", 0) == 0) {
			fprintf(stderr, "poke: the decoy loaded as a module\n");
			return 1;
		}
		close(fd);
	}

	fd = open(module, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) < 0) {
		perror(module);
		return 1;
	}
	image = malloc(st.st_size);
	if (!image || read(fd, image, st.st_size) != st.st_size) {
		perror("read module");
		return 1;
	}
	close(fd);
	if (syscall(SYS_init_module, image, (unsigned long)st.st_size, "") < 0) {
		perror("init_module");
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

static int do_connect(const char *socket_path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int i, fd;

	strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);
	for (i = 0; i < 2; i++) {
		fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			perror("poke: connect");
			return 1;
		}
		close(fd);
	}
	return 0;
}

int main(int argc, char **argv)
{
	int linger, status;
	pid_t pid;

	if (argc == 3 && !strcmp(argv[1], "connect"))
		return do_connect(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "idle"))
		return do_idle(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "uprobe"))
		return do_uprobe(argv[2]);
	if ((argc == 3 || argc == 4) && !strcmp(argv[1], "perf-cpu"))
		return do_perf_cpu(argv[2], argc == 4 && !strcmp(argv[3], "hold"));
	if ((argc == 3 || argc == 4) && !strcmp(argv[1], "initmod"))
		return do_initmod(argv[2], argc == 4 ? argv[3] : NULL);
	linger = argc == 4 && !strcmp(argv[3], "linger");
	if ((argc != 3 && !linger) || (pid = atoi(argv[2])) <= 0) {
		fprintf(stderr, "usage: poke vmread|procmem|ptrace|perf|watch <pid> [linger]\n"
				"       poke uprobe <file>\n"
				"       poke perf-cpu regs|count [hold]\n"
				"       poke initmod <module> [<decoy>]\n"
				"       poke connect <socket>\n"
				"       poke idle <socket>\n");
		return 2;
	}
	if (!strcmp(argv[1], "vmread")) {
		status = do_vmread(pid);
	} else if (!strcmp(argv[1], "procmem")) {
		status = do_procmem(pid);
	} else if (!strcmp(argv[1], "ptrace")) {
		status = do_ptrace(pid);
	} else if (!strcmp(argv[1], "perf")) {
		status = do_perf(pid);
	} else if (!strcmp(argv[1], "watch")) {
		status = do_watch(pid);
	} else {
		fprintf(stderr, "poke: unknown action: %s\n", argv[1]);
		return 2;
	}
	if (linger)
		sleep(1);
	return status;
}
