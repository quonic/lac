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
 * The same through an eBPF link, which places a probe at <offset> and at 16
 * bytes past it, attached to a program that does nothing:
 *
 *   poke uprobe-multi <file> <offset>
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
 * Loading one from a file, as it is named, where insmod would first make
 * the name absolute:
 *
 *   poke finitmod <module>
 *
 * Joining a game's own server from outside, as a program does that has the
 * server reach into the game for it. It connects twice, to show that a
 * process is reported once:
 *
 *   poke connect <socket>
 *
 * The same with two datagrams, to a socket that receives them:
 *
 *   poke send <socket>
 *
 * Changing a file through a writable shared mapping, which needs no
 * system call for the write itself:
 *
 *   poke mapwrite <file>
 *
 * Using lacd's own eBPF objects, as root can. "modlist" reads lacd's list of
 * modules, which it finds among all the eBPF programs, with <readers>
 * processes at once, <passes> times each, and fails if a pass lists a
 * module twice or lists another number of modules than /proc/modules has.
 * "mapread" asks for the map with that id and has a child process, which
 * never asked for it, look up an entry through the descriptor it inherits;
 * it prints the child's id as "reader=<pid>".
 *
 * "mapopen" asks for the map read-only, tries to change it through that
 * descriptor, which the kernel refuses, then asks for it to read and write.
 * "mapmmap" asks for the ring buffer with that id and has a child process
 * map it through the descriptor it inherits: "whole" writable, which the
 * kernel refuses, "page" its first page writable, as its reader does; it
 * prints "mapper=<pid>".
 * "getfd" takes descriptor <fd> of process <pid> and maps it as "mapmmap
 * page" does. "mapuse" asks for the map and has a child process ask the
 * kernel about it, bind it to a program of its own, and pin it at <path>
 * through the descriptor it inherits; it prints "reader=<pid> pin=<result>".
 * "linkget" asks for the link with that id and prints "pid=<pid>
 * result=<result>". With "userns", it first makes a user namespace of its
 * own, where it has every capability, and afterwards uses CAP_SYS_ADMIN
 * there, on the same thread, to set the host name of a UTS namespace of its
 * own; it adds " hostname=<result>". A result is "ok" or the name of the
 * error.
 *
 *   poke modlist <readers> <passes>
 *   poke mapread <map id>
 *   poke mapopen <map id>
 *   poke mapmmap <map id> whole|page
 *   poke getfd <pid> <fd>
 *   poke mapuse <map id> <path>
 *   poke linkget <link id> [userns]
 *
 * It can also stand in for a process trying to keep games from registering:
 *
 *   poke idle <socket>   hold 200 connections to lacd open without sending
 *
 * And for keeping lacd busy, from inside a session:
 *
 *   poke mapexec <file>  map <file> executable, say "mapped", and wait
 *   poke forks <count>   start <count> processes that exit at once, one at a
 *                        time, as fast as it can
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * The first mapping that can be read: under Wine, the first ones are
 * address space it keeps for itself, with no access.
 */
static unsigned long first_mapping(pid_t pid)
{
	char path[64], line[512], perms[5];
	unsigned long start;
	FILE *maps;

	snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	maps = fopen(path, "r");
	if (!maps) {
		perror(path);
		exit(1);
	}
	while (fgets(line, sizeof(line), maps)) {
		if (sscanf(line, "%lx-%*x %4s", &start, perms) == 2 && perms[0] == 'r') {
			fclose(maps);
			return start;
		}
	}
	fprintf(stderr, "%s: no readable mapping\n", path);
	exit(1);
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

static int do_uprobe_multi(const char *path, unsigned long offset)
{
	struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	unsigned long offsets[] = { offset, offset + 16 };
	union bpf_attr attr;
	int prog, link;

	memset(&attr, 0, sizeof(attr));
	attr.prog_type = BPF_PROG_TYPE_KPROBE;
	attr.expected_attach_type = BPF_TRACE_UPROBE_MULTI;
	attr.insns = (uintptr_t)insns;
	attr.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	attr.license = (uintptr_t)"GPL";
	prog = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	if (prog < 0) {
		perror("poke: load program");
		return 1;
	}

	memset(&attr, 0, sizeof(attr));
	attr.link_create.prog_fd = prog;
	attr.link_create.attach_type = BPF_TRACE_UPROBE_MULTI;
	attr.link_create.uprobe_multi.path = (uintptr_t)path;
	attr.link_create.uprobe_multi.offsets = (uintptr_t)offsets;
	attr.link_create.uprobe_multi.cnt = sizeof(offsets) / sizeof(offsets[0]);
	link = syscall(SYS_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	if (link < 0) {
		perror("poke: uprobe_multi link");
		return 1;
	}
	close(link);
	close(prog);
	return 0;
}

/* A descriptor for lacd's program that lists the modules, or -1. */
static int find_module_lister(void)
{
	struct bpf_prog_info info;
	union bpf_attr attr;
	__u32 id = 0;
	int fd;

	for (;;) {
		memset(&attr, 0, sizeof(attr));
		attr.start_id = id;
		if (syscall(SYS_bpf, BPF_PROG_GET_NEXT_ID, &attr, sizeof(attr)) < 0)
			return -1;
		id = attr.next_id;
		memset(&attr, 0, sizeof(attr));
		attr.prog_id = id;
		fd = syscall(SYS_bpf, BPF_PROG_GET_FD_BY_ID, &attr, sizeof(attr));
		if (fd < 0)
			continue;
		memset(&info, 0, sizeof(info));
		memset(&attr, 0, sizeof(attr));
		attr.info.bpf_fd = fd;
		attr.info.info_len = sizeof(info);
		attr.info.info = (uintptr_t)&info;
		/* The kernel keeps 15 bytes of a program's name. */
		if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0 &&
		    !strcmp(info.name, "lac_dump_module"))
			return fd;
		close(fd);
	}
}

/* Lines in /proc/modules. */
static int count_modules(void)
{
	char line[512];
	FILE *modules;
	int n = 0;

	modules = fopen("/proc/modules", "r");
	if (!modules) {
		perror("/proc/modules");
		exit(1);
	}
	while (fgets(line, sizeof(line), modules))
		n++;
	fclose(modules);
	return n;
}

#define MODULE_NAME_LEN 56
#define MAX_MODULES 1024

/* Reads the list <passes> times through its own link; 0 if every pass was right. */
static int read_module_list(int prog, int passes, int expected)
{
	static char names[MAX_MODULES][MODULE_NAME_LEN];
	char buf[4096];
	union bpf_attr attr;
	int link, iter, n, i, j, pass, bad = 0;
	size_t have;
	ssize_t got;

	memset(&attr, 0, sizeof(attr));
	attr.link_create.prog_fd = prog;
	attr.link_create.attach_type = BPF_TRACE_ITER;
	link = syscall(SYS_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	if (link < 0) {
		perror("poke: iterator link");
		return 1;
	}
	for (pass = 0; pass < passes; pass++) {
		memset(&attr, 0, sizeof(attr));
		attr.iter_create.link_fd = link;
		iter = syscall(SYS_bpf, BPF_ITER_CREATE, &attr, sizeof(attr));
		if (iter < 0) {
			perror("poke: iterator");
			return 1;
		}
		n = 0;
		have = 0;
		while ((got = read(iter, buf + have, sizeof(buf) - have)) > 0) {
			have += got;
			for (i = 0; i + MODULE_NAME_LEN <= have; i += MODULE_NAME_LEN) {
				if (n < MAX_MODULES)
					memcpy(names[n], buf + i, MODULE_NAME_LEN);
				n++;
			}
			memmove(buf, buf + i, have - i);
			have -= i;
		}
		close(iter);
		if (got < 0) {
			perror("poke: read iterator");
			return 1;
		}
		if (n != expected) {
			fprintf(stderr, "poke: pass %d listed %d modules, /proc/modules has %d\n",
				pass, n, expected);
			bad = 1;
		}
		for (i = 0; i < n && i < MAX_MODULES; i++)
			for (j = i + 1; j < n && j < MAX_MODULES; j++)
				if (!strncmp(names[i], names[j], MODULE_NAME_LEN)) {
					fprintf(stderr, "poke: pass %d listed %.*s twice\n",
						pass, MODULE_NAME_LEN, names[i]);
					bad = 1;
				}
	}
	close(link);
	return bad;
}

static int do_modlist(int readers, int passes)
{
	int prog, expected, i, status, bad = 0;
	pid_t pid;

	prog = find_module_lister();
	if (prog < 0) {
		fprintf(stderr, "poke: lacd's lac_dump_modules is not loaded\n");
		return 1;
	}
	expected = count_modules();
	for (i = 0; i < readers; i++) {
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return 1;
		}
		if (pid == 0)
			_exit(read_module_list(prog, passes, expected));
	}
	while (wait(&status) > 0)
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			bad = 1;
	return bad;
}

static int do_mapread(unsigned int id)
{
	static char key[4096], value[65536];
	union bpf_attr attr;
	int fd, status;
	pid_t child;

	memset(&attr, 0, sizeof(attr));
	attr.map_id = id;
	fd = syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
	if (fd < 0) {
		perror("poke: map by id");
		return 1;
	}
	child = fork();
	if (child < 0) {
		perror("fork");
		return 1;
	}
	/* Whether the entry is there does not matter: the kernel asks first. */
	if (child == 0) {
		memset(&attr, 0, sizeof(attr));
		attr.map_fd = fd;
		attr.key = (uintptr_t)key;
		attr.value = (uintptr_t)value;
		syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
		_exit(0);
	}
	waitpid(child, &status, 0);
	printf("reader=%d\n", child);
	return 0;
}

static int map_fd_by_id(unsigned int id, unsigned int flags)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_id = id;
	attr.open_flags = flags;
	return syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
}

static const char *result(int rc)
{
	static char other[16];

	if (rc >= 0)
		return "ok";
	switch (errno) {
	case EPERM:
		return "EPERM";
	case EACCES:
		return "EACCES";
	case EEXIST:
		return "EEXIST";
	}
	snprintf(other, sizeof(other), "%d", errno);
	return other;
}

static int do_mapopen(unsigned int id)
{
	union bpf_attr attr;
	int ro, rw;

	ro = map_fd_by_id(id, BPF_F_RDONLY);
	if (ro < 0) {
		perror("poke: map by id, read-only");
		return 1;
	}
	/*
	 * No key: were the change let through, it would fail on that, and the
	 * map stays as it was either way.
	 */
	memset(&attr, 0, sizeof(attr));
	attr.map_fd = ro;
	if (syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0 || errno != EPERM) {
		fprintf(stderr, "poke: a read-only descriptor was let change the map (%s)\n",
			result(-1));
		return 1;
	}
	rw = map_fd_by_id(id, 0);
	if (rw < 0) {
		perror("poke: map by id");
		return 1;
	}
	return 0;
}

/* Maps the ring buffer `fd` is for, as do_mapmmap says. */
static int map_ring(int fd, const char *how)
{
	long page = sysconf(_SC_PAGESIZE);
	void *p;

	if (!strcmp(how, "whole")) {
		p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (p != MAP_FAILED) {
			fprintf(stderr, "poke: the whole ring buffer was mapped writable\n");
			return 1;
		}
		return 0;
	}
	p = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		perror("poke: mmap");
		return 1;
	}
	return 0;
}

static int do_mapmmap(unsigned int id, const char *how)
{
	int fd = map_fd_by_id(id, 0), status;
	pid_t child;

	if (fd < 0) {
		perror("poke: map by id");
		return 1;
	}
	child = fork();
	if (child < 0) {
		perror("fork");
		return 1;
	}
	if (child == 0)
		_exit(map_ring(fd, how));
	waitpid(child, &status, 0);
	printf("mapper=%d\n", child);
	return !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int do_getfd(pid_t pid, int target)
{
	int pidfd, fd;

	pidfd = syscall(SYS_pidfd_open, pid, 0);
	if (pidfd < 0) {
		perror("poke: pidfd_open");
		return 1;
	}
	fd = syscall(SYS_pidfd_getfd, pidfd, target, 0);
	if (fd < 0) {
		perror("poke: pidfd_getfd");
		return 1;
	}
	return map_ring(fd, "page");
}

/* A program that does nothing, to bind a map to; -1 if it cannot be loaded. */
static int load_nothing(void)
{
	struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
	attr.insns = (uintptr_t)insns;
	attr.insn_cnt = sizeof(insns) / sizeof(insns[0]);
	attr.license = (uintptr_t)"GPL";
	return syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
}

static int do_mapuse(unsigned int id, const char *path)
{
	int fd, prog, pipefd[2], status;
	struct bpf_map_info info;
	union bpf_attr attr;
	char pinned[16] = "";
	pid_t child;

	fd = map_fd_by_id(id, 0);
	if (fd < 0 || pipe(pipefd) < 0) {
		perror("poke: map by id");
		return 1;
	}
	child = fork();
	if (child < 0) {
		perror("fork");
		return 1;
	}
	if (child == 0) {
		memset(&info, 0, sizeof(info));
		memset(&attr, 0, sizeof(attr));
		attr.info.bpf_fd = fd;
		attr.info.info_len = sizeof(info);
		attr.info.info = (uintptr_t)&info;
		if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) < 0)
			_exit(1);
		prog = load_nothing();
		if (prog < 0)
			_exit(1);
		memset(&attr, 0, sizeof(attr));
		attr.prog_bind_map.prog_fd = prog;
		attr.prog_bind_map.map_fd = fd;
		if (syscall(SYS_bpf, BPF_PROG_BIND_MAP, &attr, sizeof(attr)) < 0)
			_exit(1);
		memset(&attr, 0, sizeof(attr));
		attr.pathname = (uintptr_t)path;
		attr.bpf_fd = fd;
		snprintf(pinned, sizeof(pinned), "%s",
			 result(syscall(SYS_bpf, BPF_OBJ_PIN, &attr, sizeof(attr))));
		if (write(pipefd[1], pinned, strlen(pinned)) < 0)
			_exit(1);
		_exit(0);
	}
	close(pipefd[1]);
	if (read(pipefd[0], pinned, sizeof(pinned) - 1) < 0)
		pinned[0] = 0;
	waitpid(child, &status, 0);
	printf("reader=%d pin=%s\n", child, pinned);
	return !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int do_linkget(unsigned int id, int userns)
{
	static const char name[] = "lac-userns";
	union bpf_attr attr;
	const char *got;

	if (userns && unshare(CLONE_NEWUSER | CLONE_NEWUTS) < 0) {
		perror("unshare");
		return 1;
	}
	memset(&attr, 0, sizeof(attr));
	attr.link_id = id;
	got = result(syscall(SYS_bpf, BPF_LINK_GET_FD_BY_ID, &attr, sizeof(attr)));
	if (!userns) {
		printf("pid=%d result=%s\n", getpid(), got);
		return 0;
	}
	printf("pid=%d result=%s", getpid(), got);
	printf(" hostname=%s\n", result(sethostname(name, sizeof(name) - 1)));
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

static int do_mapwrite(const char *path)
{
	char *page;
	int fd = open(path, O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		perror(path);
		return 1;
	}
	page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (page == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	page[16] ^= 0xff;
	msync(page, 4096, MS_SYNC);
	munmap(page, 4096);
	close(fd);
	return 0;
}

static int do_finitmod(const char *module)
{
	int fd = open(module, O_RDONLY | O_CLOEXEC);

	if (fd < 0 || syscall(SYS_finit_module, fd, "", 0) < 0) {
		perror(module);
		return 1;
	}
	close(fd);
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

static int do_send(const char *socket_path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int i, fd;

	strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		perror("poke: socket");
		return 1;
	}
	for (i = 0; i < 2; i++) {
		if (sendto(fd, "poke", 4, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			perror("poke: send");
			return 1;
		}
	}
	close(fd);
	return 0;
}

static int do_mapexec(const char *path)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0 || fstat(fd, &st) < 0) {
		perror(path);
		return 1;
	}
	if (mmap(NULL, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	printf("mapped\n");
	fflush(stdout);
	pause();
	return 0;
}

static int do_forks(int count)
{
	pid_t child;
	int i;

	for (i = 0; i < count; i++) {
		child = fork();
		if (child < 0) {
			perror("fork");
			return 1;
		}
		if (child == 0)
			_exit(0);
		waitpid(child, NULL, 0);
	}
	return 0;
}

int main(int argc, char **argv)
{
	int linger, status;
	pid_t pid;

	if (argc == 3 && !strcmp(argv[1], "connect"))
		return do_connect(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "send"))
		return do_send(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "idle"))
		return do_idle(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "mapexec"))
		return do_mapexec(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "forks"))
		return do_forks(atoi(argv[2]));
	if (argc == 3 && !strcmp(argv[1], "mapwrite"))
		return do_mapwrite(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "uprobe"))
		return do_uprobe(argv[2]);
	if ((argc == 3 || argc == 4) && !strcmp(argv[1], "perf-cpu"))
		return do_perf_cpu(argv[2], argc == 4 && !strcmp(argv[3], "hold"));
	if (argc == 4 && !strcmp(argv[1], "uprobe-multi"))
		return do_uprobe_multi(argv[2], strtoul(argv[3], NULL, 0));
	if ((argc == 3 || argc == 4) && !strcmp(argv[1], "initmod"))
		return do_initmod(argv[2], argc == 4 ? argv[3] : NULL);
	if (argc == 3 && !strcmp(argv[1], "finitmod"))
		return do_finitmod(argv[2]);
	if (argc == 4 && !strcmp(argv[1], "modlist"))
		return do_modlist(atoi(argv[2]), atoi(argv[3]));
	if (argc == 3 && !strcmp(argv[1], "mapread"))
		return do_mapread(strtoul(argv[2], NULL, 0));
	if (argc == 3 && !strcmp(argv[1], "mapopen"))
		return do_mapopen(strtoul(argv[2], NULL, 0));
	if (argc == 4 && !strcmp(argv[1], "mapmmap"))
		return do_mapmmap(strtoul(argv[2], NULL, 0), argv[3]);
	if (argc == 4 && !strcmp(argv[1], "getfd"))
		return do_getfd(atoi(argv[2]), atoi(argv[3]));
	if (argc == 4 && !strcmp(argv[1], "mapuse"))
		return do_mapuse(strtoul(argv[2], NULL, 0), argv[3]);
	if (argc == 3 && !strcmp(argv[1], "linkget"))
		return do_linkget(strtoul(argv[2], NULL, 0), 0);
	if (argc == 4 && !strcmp(argv[1], "linkget") && !strcmp(argv[3], "userns"))
		return do_linkget(strtoul(argv[2], NULL, 0), 1);
	linger = argc == 4 && !strcmp(argv[3], "linger");
	if ((argc != 3 && !linger) || (pid = atoi(argv[2])) <= 0) {
		fprintf(stderr, "usage: poke vmread|procmem|ptrace|perf|watch <pid> [linger]\n"
				"       poke uprobe <file>\n"
				"       poke perf-cpu regs|count [hold]\n"
				"       poke uprobe-multi <file> <offset>\n"
				"       poke mapwrite <file>\n"
				"       poke initmod <module> [<decoy>]\n"
				"       poke finitmod <module>\n"
				"       poke modlist <readers> <passes>\n"
				"       poke mapread <map id>\n"
				"       poke mapopen <map id>\n"
				"       poke mapmmap <map id> whole|page\n"
				"       poke getfd <pid> <fd>\n"
				"       poke mapuse <map id> <path>\n"
				"       poke linkget <link id> [userns]\n"
				"       poke connect <socket>\n"
				"       poke send <socket>\n"
				"       poke idle <socket>\n"
				"       poke mapexec <file>\n"
				"       poke forks <count>\n");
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
