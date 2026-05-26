/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Data shared between the kernel side and lacd. lacd/kernel.odin mirrors
 * these structs; change both together.
 */
#ifndef LAC_EVENT_H
#define LAC_EVENT_H

#define LAC_COMM_LEN 16

/* The single entry of the `lac_config` map, written by lacd before it attaches. */
struct lac_config {
	/* lacd itself; what it does to inspect a game is not reported. */
	__u32 lacd_tgid;
};

/* Per-task record marking a task as part of a registered game. */
struct lac_task {
	/* Never 0: lacd numbers sessions from 1. */
	__u64 session;
	/* Rate limit for mapping events; only used on a thread-group leader. */
	__u64 last_map_event_ns;
	__u32 suppressed_map_events;
	__u32 pad;
};

enum lac_event_kind {
	LAC_EVENT_ACCESS = 1,
	LAC_EVENT_EXEC_MAP = 2,
	LAC_EVENT_PROCESS = 3,
};

/* Starts every record in the ring buffer. */
struct lac_event_header {
	__u64 ts_boot_ns;
	/* Assigned before the ring buffer reservation, so a dropped event leaves a gap. */
	__u64 seq;
	__u32 kind;
	__u32 pad;
};

/* A process asked the kernel for access to a registered process. */
struct lac_access_event {
	struct lac_event_header header;
	__u64 target_session;
	/* 0 unless the actor is itself part of a registered game. */
	__u64 actor_session;
	/* With actor_tgid, identifies the actor even after its id is reused. */
	__u64 actor_start_ns;
	/* The actor's executable, in case it exits before lacd can look. */
	__u64 actor_exe_ino;
	__u32 actor_exe_dev;
	/* PTRACE_MODE_* flags the kernel was asked to check. */
	__u32 mode;
	__u32 actor_tgid;
	__u32 actor_pid;
	__u32 actor_ppid;
	__u32 actor_uid;
	__u32 target_tgid;
	__u32 pad;
	char actor_comm[LAC_COMM_LEN];
};

#define LAC_MAP_ANONYMOUS 0x1 /* not backed by a file */
#define LAC_MAP_WRITABLE  0x2 /* writable and executable at once */
#define LAC_MAP_MPROTECT  0x4 /* an existing mapping changed protection */

/*
 * A registered process is about to gain executable memory, or make
 * executable memory writable. This says that the address space changed, not
 * what it now holds: lacd follows up with lac_dump_exec_vmas.
 */
struct lac_map_event {
	struct lac_event_header header;
	__u64 session;
	__u32 tgid;
	__u32 pid;
	__u32 flags;
	/* Events of this process left out since the last one that was sent. */
	__u32 suppressed;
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
_Static_assert(sizeof(struct lac_access_event) == 104, "lac_access_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_map_event) == 48, "lac_map_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_process_event) == 48, "lac_process_event layout changed; update lacd/kernel.odin");
_Static_assert(sizeof(struct lac_vma_record) == 32, "lac_vma_record layout changed; update lacd/kernel.odin");

#endif
