// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel side of lac. Report-only: every hook returns the verdict it was
 * given and never denies anything.
 *
 * This file must not read user memory. Hooks are chosen so that everything
 * reported comes from kernel objects; tools/check-bpf-no-usermem enforces it
 * on the compiled object.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "lac_event.h"

char LICENSE[] SEC("license") = "GPL";

/*
 * Marks the tasks that belong to a registered game. lacd marks the process
 * that registers, through a pidfd; lac_fork marks everything it starts
 * afterwards. The record lives and dies with the task, so a recycled process
 * id is never mistaken for a game.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct lac_task);
} protected_tasks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

static __u64 next_seq;

/*
 * Session a task belongs to, or 0. Threads that existed before the process
 * registered carry no record of their own, so the thread-group leader's
 * record covers them.
 */
static __always_inline __u64 session_of(struct task_struct *task)
{
	struct task_struct *leader;
	struct lac_task *record;

	record = bpf_task_storage_get(&protected_tasks, task, 0, 0);
	if (record)
		return record->session;

	leader = task->group_leader;
	if (!leader)
		return 0;
	record = bpf_task_storage_get(&protected_tasks, leader, 0, 0);
	return record ? record->session : 0;
}

/*
 * Every thread and process a game starts joins its session. Threads are
 * marked too, so that a thread which later becomes the leader by calling
 * exec keeps the session.
 *
 * Known gap: the new task can be looked up by id for a moment before this
 * runs, while it has not yet been scheduled.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(lac_fork, struct task_struct *parent, struct task_struct *child)
{
	__u64 session = session_of(parent);
	struct lac_task *record;

	if (!session)
		return 0;

	record = bpf_task_storage_get(&protected_tasks, child, 0,
				      BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (record)
		record->session = session;
	return 0;
}

/*
 * The kernel calls this for ptrace attach, process_vm_readv/writev,
 * /proc/<pid>/mem opens and the procfs files that expose another
 * process's layout. It is not called for a process inspecting itself.
 */
SEC("lsm/ptrace_access_check")
int BPF_PROG(lac_ptrace_access_check, struct task_struct *child,
	     unsigned int mode, int ret)
{
	__u64 target_session = session_of(child);
	struct lac_event *ev;
	__u64 pid_tgid;
	__u64 seq;

	if (!target_session)
		return ret;

	seq = __sync_fetch_and_add(&next_seq, 1);
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return ret;

	pid_tgid = bpf_get_current_pid_tgid();
	ev->ts_boot_ns = bpf_ktime_get_boot_ns();
	ev->seq = seq;
	ev->target_session = target_session;
	ev->actor_session = session_of(bpf_get_current_task_btf());
	ev->kind = LAC_EVENT_ACCESS_CHECK;
	ev->mode = mode;
	ev->actor_tgid = pid_tgid >> 32;
	ev->actor_pid = (__u32)pid_tgid;
	ev->actor_uid = (__u32)bpf_get_current_uid_gid();
	ev->target_tgid = child->tgid;
	bpf_get_current_comm(ev->actor_comm, sizeof(ev->actor_comm));
	bpf_ringbuf_submit(ev, 0);

	return ret;
}
