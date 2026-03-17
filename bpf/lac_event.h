/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Data shared between the kernel side and lacd. lacd/main.odin mirrors these
 * structs; change both together.
 */
#ifndef LAC_EVENT_H
#define LAC_EVENT_H

#define LAC_COMM_LEN 16

/* Per-task record marking a task as part of a registered game. */
struct lac_task {
	/* Never 0: lacd numbers sessions from 1. */
	__u64 session;
};

enum lac_event_kind {
	LAC_EVENT_ACCESS_CHECK = 1,
};

/* One record in the ring buffer. */
struct lac_event {
	__u64 ts_boot_ns;
	/* Assigned before the ring buffer reservation, so a dropped event leaves a gap. */
	__u64 seq;
	__u64 target_session;
	/* 0 unless the actor is itself part of a registered game. */
	__u64 actor_session;
	__u32 kind;
	/* PTRACE_MODE_* flags the kernel was asked to check. */
	__u32 mode;
	__u32 actor_tgid;
	__u32 actor_pid;
	__u32 actor_uid;
	__u32 target_tgid;
	char actor_comm[LAC_COMM_LEN];
};

_Static_assert(sizeof(struct lac_task) == 8, "lac_task layout changed; update lacd/main.odin");
_Static_assert(sizeof(struct lac_event) == 72, "lac_event layout changed; update lacd/main.odin");

#endif
