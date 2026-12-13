/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Data shared between the kernel side and lacd. lacd/kernel.odin mirrors
 * these structs; change both together.
 */
#ifndef LAC_EVENT_H
#define LAC_EVENT_H

#define LAC_COMM_LEN 16
#define LAC_MODULE_NAME_LEN 56
#define LAC_PROG_NAME_LEN 16
/* PATH_MAX */
#define LAC_PATH_LEN 4096

/* The single entry of the `lac_config` map, written by lacd before it attaches. */
struct lac_config {
	/* lacd itself; what it does to inspect a game is not reported. */
	__u32 lacd_tgid;
	/*
	 * The perf event type that stands for a user-space probe on this
	 * kernel, from /sys/bus/event_source/devices/uprobe/type; 0 if none.
	 */
	__u32 uprobe_type;
};

/* Per-task record marking a task as part of a registered game. */
struct lac_task {
	/* Never 0. Session 1 is lacd itself; games are numbered from 2. */
	__u64 session;
	/* Rate limit for mapping events; only used on a thread-group leader. */
	__u64 last_map_event_ns;
	__u32 suppressed_map_events;
	__u32 pad;
};

/*
 * Events 1 to 3 and 7 concern a registered game. Events 4 to 6 concern the
 * kernel itself, which every game depends on, and are reported whether or
 * not a game is registered.
 */
enum lac_event_kind {
	LAC_EVENT_ACCESS = 1,
	LAC_EVENT_EXEC_MAP = 2,
	LAC_EVENT_PROCESS = 3,
	LAC_EVENT_MODULE = 4,
	LAC_EVENT_BPF_PROG = 5,
	LAC_EVENT_KERNEL_ACCESS = 6,
	LAC_EVENT_PERF = 7,
	LAC_EVENT_MODULE_FREE = 8,
	LAC_EVENT_CONNECT = 9,
	LAC_EVENT_MAPPED_FILE_WRITE = 10,
	LAC_EVENT_CONNECT_OUT = 11,
	LAC_EVENT_UPROBE = 12,
	LAC_EVENT_BPF_ACCESS = 13,
};

/* Starts every record in the ring buffer. */
struct lac_event_header {
	__u64 ts_boot_ns;
	/* Assigned before the ring buffer reservation, so a dropped event leaves a gap. */
	__u64 seq;
	__u32 kind;
	__u32 pad;
};

/*
 * One state of one file, as the kernel side saw it. lacd hashes a file it
 * finds later only if it still matches, so a file that was replaced or
 * rewritten since is never taken for the one the kernel used.
 */
struct lac_file_id {
	__u64 ino;
	__u64 size;
	/* When the file last changed. */
	__s64 ctime_sec;
	__u32 ctime_nsec;
	__u32 dev;
};

/*
 * The process that did what an event reports.
 *
 * An event with an actor is followed by the path of the actor's program, as
 * the actor saw it: exe_path_len bytes, including the NUL, starting right
 * after the event's struct. The event is only as long as the path needs.
 */
struct lac_actor {
	/* With tgid, identifies the process even after its id is reused. */
	__u64 start_ns;
	/* Its program, in case it exits before lacd can look. */
	struct lac_file_id exe;
	__u32 tgid;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	/* Length of the path after the event, or a negative errno. */
	__s32 exe_path_len;
	__u32 pad;
	char comm[LAC_COMM_LEN];
};

/* A process asked the kernel for access to a registered process. */
struct lac_access_event {
	struct lac_event_header header;
	__u64 target_session;
	/* 0 unless the actor is itself part of a registered game. */
	__u64 actor_session;
	/* PTRACE_MODE_* flags the kernel was asked to check. */
	__u32 mode;
	__u32 target_tgid;
	struct lac_actor actor;
};

#define LAC_MAP_ANONYMOUS 0x1 /* not backed by a file */
#define LAC_MAP_WRITABLE  0x2 /* writable and executable at once */
#define LAC_MAP_MPROTECT  0x4 /* an existing mapping changed protection */
#define LAC_MAP_DELETED   0x8 /* the file has no name left in any directory */
#define LAC_MAP_MEMORY    0x10 /* the file never existed outside memory */

/*
 * A registered process is about to gain executable memory, or make
 * executable memory writable. This says that the address space changed:
 * lacd follows up with lac_dump_exec_vmas.
 *
 * For a file it also says which file, followed by the file's path as the
 * process saw it, path_len bytes including the NUL, as for an actor's
 * program. A mapping that is gone before lacd looks is reported from this.
 * After an mprotect there is no path (-EOPNOTSUPP): the kernel does not let
 * that hook read it on every kernel LAC supports.
 */
struct lac_map_event {
	struct lac_event_header header;
	__u64 session;
	__u32 tgid;
	__u32 pid;
	__u32 flags;
	/* Events of this process left out since the last one that was sent. */
	__u32 suppressed;
	/* All 0 without a file. */
	struct lac_file_id file;
	/* 0 without a file, or a negative errno. */
	__s32 path_len;
	__u32 pad;
};

enum lac_process_change {
	LAC_PROCESS_FORK = 1,
	LAC_PROCESS_EXEC = 2,
	LAC_PROCESS_EXIT = 3,
};

/* A process joined a session, replaced its program, or ended. */
struct lac_process_event {
	struct lac_event_header header;
	__u64 session;
	__u32 change;
	__u32 tgid;
	__u32 parent_tgid;
	__u32 pad;
};

/* The module was read from a file, described by the file_* fields and path. */
#define LAC_MODULE_FROM_FILE 0x1

/* A kernel module was loaded. */
struct lac_module_event {
	struct lac_event_header header;
	struct lac_actor actor;
	/* The module's taint flags, as in /sys/module/<name>/taint. */
	__u64 taints;
	__u64 file_ino;
	__u64 file_size;
	/* When the file last changed, as the kernel read it. */
	__s64 file_ctime_sec;
	__u32 flags;
	/* Length of path including its NUL, or a negative errno. */
	__s32 path_len;
	__u32 file_ctime_nsec;
	__u32 pad;
	char name[LAC_MODULE_NAME_LEN];
	/* As the loading process sees it. */
	char path[LAC_PATH_LEN];
};

/* An eBPF program is being loaded. It may still fail verification. */
struct lac_bpf_prog_event {
	struct lac_event_header header;
	struct lac_actor actor;
	/* enum bpf_prog_type and enum bpf_attach_type; both are stable ABI. */
	__u32 prog_type;
	__u32 attach_type;
	char name[LAC_PROG_NAME_LEN];
};

/*
 * Interfaces that reach into kernel or physical memory, or change the
 * running kernel. These are the operations kernel lockdown exists to stop;
 * the kernel's numbers for them change between versions, so they are
 * translated to these.
 */
enum lac_kernel_access {
	LAC_KERNEL_DEV_MEM = 1,
	LAC_KERNEL_KCORE = 2,
	LAC_KERNEL_MSR = 3,
	LAC_KERNEL_IOPORT = 4,
	LAC_KERNEL_PCI_ACCESS = 5,
	LAC_KERNEL_KEXEC = 6,
	LAC_KERNEL_UNSIGNED_MODULE = 7,
	LAC_KERNEL_KPROBES = 8,
	LAC_KERNEL_BPF_READ_KERNEL = 9,
	LAC_KERNEL_BPF_WRITE_USER = 10,
	LAC_KERNEL_DEBUGGER_READ = 11,
	LAC_KERNEL_DEBUGGER_WRITE = 12,
	LAC_KERNEL_ACPI_TABLES = 13,
	LAC_KERNEL_MMIOTRACE = 14,
};

/*
 * A process used one of those interfaces, or tried to and was refused.
 * Sent once per process, interface and verdict.
 */
struct lac_kernel_access_event {
	struct lac_event_header header;
	struct lac_actor actor;
	__u32 access;
	/* 1 if the kernel refused, lockdown or another security module. */
	__u32 refused;
};

/* The event leaves out what happens in user space. */
#define LAC_PERF_EXCLUDE_USER 0x1
/* Its kind writes a hardware trace, such as intel_pt (an AUX buffer). */
#define LAC_PERF_AUX          0x2

/*
 * A performance-monitoring event was created on a registered process, which
 * covers sampling it and hardware breakpoints on its memory; or a user-space
 * probe was created on any program; or an event was opened on a whole CPU
 * and can see into whatever user space runs there.
 */
struct lac_perf_event {
	struct lac_event_header header;
	struct lac_actor actor;
	/* 0, like target_tgid, if the event is not aimed at a registered process. */
	__u64 target_session;
	__u64 actor_session;
	__u64 config;
	__u32 target_tgid;
	/*
	 * The kernel's number for the kind of event, as in
	 * /sys/bus/event_source/devices/<kind>/type. The kernel may have
	 * replaced the perf_event_attr.type the caller passed.
	 */
	__u32 type;
	/* HW_BREAKPOINT_* for breakpoints, else 0. */
	__u32 bp_type;
	/* The CPU it is bound to, or -1 if it follows its target from CPU to CPU. */
	__s32 cpu;
	/* PERF_SAMPLE_* bits: what each sample records, if it samples. */
	__u64 sample_type;
	/* LAC_PERF_* */
	__u32 flags;
	__u32 pad;
};

/*
 * A process outside a session connected to a unix socket that a process of
 * the session listens on, or sent a datagram to a unix socket that a process
 * of the session made.
 */
struct lac_connect_event {
	struct lac_event_header header;
	struct lac_actor actor;
	__u64 target_session;
	__u64 actor_session;
	/*
	 * The process that started listening on the socket, or that made the
	 * datagram socket.
	 */
	__u32 listener_tgid;
	/* SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET. */
	__u32 socket_type;
};

/*
 * A process of a session connected to a unix socket that a process outside
 * the session listens on. Sent once per session and listening process.
 *
 * The path that follows is the listener's program, not the actor's, with
 * listener.exe_path_len bytes: the listener is the one lacd describes.
 */
struct lac_connect_out_event {
	struct lac_event_header header;
	/* The process of the session that connected; its program is left out. */
	struct lac_actor actor;
	/* The process that started listening on the socket; tgid only if it is gone. */
	struct lac_actor listener;
	__u64 session;
	/* 0 unless the listener is part of another session. */
	__u64 listener_session;
	/* SOCK_STREAM or SOCK_SEQPACKET. */
	__u32 socket_type;
	__u32 pad;
};

/*
 * A user-space probe was placed on a file, through tracefs, a perf event or
 * an eBPF link. Sent once per process and file. The file is given the way
 * lac_vma_record gives it, so lacd can tell whether a session maps it.
 *
 * No path follows: the program that sees this cannot read one, so the
 * actor's exe_path_len is -EOPNOTSUPP.
 */
struct lac_uprobe_event {
	struct lac_event_header header;
	struct lac_actor actor;
	__u64 actor_session;
	__u64 ino;
	/* Where in the file, in bytes: the first offset if there are several. */
	__u64 offset;
	__u32 dev;
	__u32 pad;
};

/* A kernel module was removed, or its loading failed after it was reported. */
struct lac_module_free_event {
	struct lac_event_header header;
	struct lac_actor actor;
	char name[LAC_MODULE_NAME_LEN];
};

/* The kinds of eBPF object lac has. */
enum lac_bpf_object {
	LAC_BPF_MAP = 1,
	LAC_BPF_PROG = 2,
	LAC_BPF_LINK = 3,
};

/*
 * One of lac's own eBPF objects, as lacd lists them in the `own_objects`
 * map once it has loaded them. The kernel numbers each kind on its own.
 */
struct lac_own_object {
	__u32 kind;
	__u32 id;
};

enum lac_bpf_access {
	/* Got a descriptor for it: by its id, or from where it was pinned. */
	LAC_BPF_OPEN = 1,
	/* Looked up a map's entries, or the keys it has. */
	LAC_BPF_READ = 2,
	/* Changed, deleted or froze a map's entries. */
	LAC_BPF_WRITE = 3,
	/* Mapped a map into its memory. */
	LAC_BPF_MMAP = 4,
	/* Pinned it in a BPF filesystem. */
	LAC_BPF_PIN = 5,
	/* Asked the kernel about it: its type, name, ids and so on. */
	LAC_BPF_INFO = 6,
	/* Bound a map to a program of its own. */
	LAC_BPF_BIND = 7,
};

/*
 * A process other than lacd got a descriptor for one of lac's own maps,
 * programs or links, or used one, once the kernel let it. Sent once per
 * process, object, access and writability. Followed by the actor's path.
 */
struct lac_bpf_access_event {
	struct lac_event_header header;
	struct lac_actor actor;
	__u32 object;
	__u32 id;
	__u32 access;
	/*
	 * For LAC_BPF_OPEN of a map: 1 if the descriptor lets it be changed.
	 * For LAC_BPF_MMAP: 1 if the memory is writable.
	 */
	__u32 writable;
};

/* How many sessions a file mapped executable remembers. */
#define LAC_FILE_SESSIONS 8

enum lac_file_change {
	/* Opened for writing. */
	LAC_FILE_OPEN = 1,
	/* Written to: write, pwrite, io_uring, splice, copy_file_range, fallocate. */
	LAC_FILE_WRITE = 2,
	LAC_FILE_TRUNCATE = 3,
	/* Mapped writable and shared, which writes without system calls. */
	LAC_FILE_SHARED_MAPPING = 4,
	/*
	 * A writable shared mapping of the file already existed when a session
	 * mapped it executable. The actor is the process of the session.
	 */
	LAC_FILE_SHARED_MAPPING_BEFORE = 5,
};

/*
 * A file that a session has mapped executable is being changed. Sent once
 * per file, actor and kind of change, and again a second after the last one
 * if it goes on. Followed by the actor's path.
 */
struct lac_file_write_event {
	struct lac_event_header header;
	/* The file before the change. */
	struct lac_file_id file;
	/* The sessions that mapped it executable; 0 for an unused place. */
	__u64 sessions[LAC_FILE_SESSIONS];
	/* Not 0 if more sessions mapped it than there are places for. */
	__u32 overflow;
	__u32 change;
	__u64 actor_session;
	struct lac_actor actor;
};

/*
 * Indexes into the `counters` map, which lacd reads to check on the kernel
 * side. The hook counters only count calls made by lacd itself: lacd does
 * something that must reach each hook and then looks whether it did.
 */
enum lac_counter {
	/* Events that found the buffer full. */
	LAC_COUNTER_DROPPED = 0,
	LAC_COUNTER_PTRACE_ACCESS_CHECK = 1,
	LAC_COUNTER_MMAP_FILE = 2,
	LAC_COUNTER_FILE_MPROTECT = 3,
	LAC_COUNTER_PERF_EVENT_ALLOC = 4,
	LAC_COUNTER_BPF_PROG_LOAD = 5,
	LAC_COUNTER_COUNT = 6,
};

/* One process, as written by the lac_dump_tasks iterator. */
struct lac_task_record {
	__u64 start_ns;
	/* 0 if the process is not part of a session. */
	__u64 session;
	__u32 tgid;
	__u32 pad;
};

/*
 * One performance event open on a whole CPU that can see into user space,
 * as written by the lac_dump_perf_events iterator. `holder` is the process
 * that has it open.
 */
struct lac_open_perf_record {
	struct lac_actor holder;
	__u64 config;
	__u64 sample_type;
	__u32 type;
	__u32 bp_type;
	__s32 cpu;
	__u32 flags;
};

/* One loaded eBPF program, as written by the lac_dump_bpf_progs iterator. */
struct lac_prog_record {
	__u64 load_time_ns;
	__u32 id;
	__u32 prog_type;
	__u32 attach_type;
	__u32 uid;
	char name[LAC_PROG_NAME_LEN];
};

#define LAC_VMA_WRITABLE 0x1
#define LAC_VMA_FILE     0x2
/* The file has no name left in any directory. */
#define LAC_VMA_DELETED  0x4
/* The file never existed outside memory (memfd, shared anonymous memory). */
#define LAC_VMA_MEMORY   0x8

/*
 * One executable mapping, as written by the lac_dump_exec_vmas iterator.
 * There is no path here: lacd reads it from /proc/<pid>/map_files, which
 * names the file the way the process sees it.
 */
struct lac_vma_record {
	__u64 start;
	__u64 end;
	__u64 ino;
	__u32 dev;
	__u32 flags;
};

_Static_assert(sizeof(struct lac_task) == 24, "lac_task layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_event_header) == 24, "lac_event_header layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_file_id) == 32, "lac_file_id layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_actor) == 80, "lac_actor layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_module_event) == 4304, "lac_module_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_bpf_prog_event) == 128, "lac_bpf_prog_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_kernel_access_event) == 112, "lac_kernel_access_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_perf_event) == 160, "lac_perf_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_access_event) == 128, "lac_access_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_map_event) == 88, "lac_map_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_process_event) == 48, "lac_process_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_connect_event) == 128, "lac_connect_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_connect_out_event) == 208, "lac_connect_out_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_uprobe_event) == 136, "lac_uprobe_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_module_free_event) == 160, "lac_module_free_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_file_write_event) == 216, "lac_file_write_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_own_object) == 8, "lac_own_object layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_bpf_access_event) == 120, "lac_bpf_access_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_task_record) == 24, "lac_task_record layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_open_perf_record) == 112, "lac_open_perf_record layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_prog_record) == 40, "lac_prog_record layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_vma_record) == 32, "lac_vma_record layout changed; update lacd/kernel.odin");

/* One loaded module, as written by the lac_dump_modules iterator. */
struct lac_module_record {
	char name[LAC_MODULE_NAME_LEN];
};

_Static_assert(sizeof(struct lac_module_record) == 56, "lac_module_record layout changed; update lacd/kernel.odin");

#endif
