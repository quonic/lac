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

/* Not in vmlinux.h: these are macros in the kernel headers. */
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4
#define VM_WRITE   0x2
#define VM_EXEC    0x4
#define TMPFS_MAGIC     0x01021994
#define HUGETLBFS_MAGIC 0x958458f6
#define SB_KERNMOUNT    (1UL << 22)

/* At most one mapping event per process in this long; see exec_map_event. */
#define MAP_EVENT_INTERVAL_NS 1000000000ULL

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lac_config);
} lac_config SEC(".maps");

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
 * The record of the process a task belongs to, or NULL if it is not part of
 * a game. Threads that existed before the process registered carry no record
 * of their own, so the thread-group leader's record is the one that counts.
 */
static __always_inline struct lac_task *record_of(struct task_struct *task)
{
	struct task_struct *leader = task->group_leader;
	struct lac_task *record = NULL;

	if (leader)
		record = bpf_task_storage_get(&protected_tasks, leader, 0, 0);
	if (!record)
		record = bpf_task_storage_get(&protected_tasks, task, 0, 0);
	return record;
}

static __always_inline __u64 session_of(struct task_struct *task)
{
	struct lac_task *record = record_of(task);

	return record ? record->session : 0;
}

static __always_inline bool is_lacd(__u32 tgid)
{
	__u32 key = 0;
	struct lac_config *cfg = bpf_map_lookup_elem(&lac_config, &key);

	return cfg && cfg->lacd_tgid == tgid;
}

/* Reserves an event and fills in its header. NULL if the buffer is full. */
static __always_inline void *reserve_event(__u32 kind, __u64 size)
{
	__u64 seq = __sync_fetch_and_add(&next_seq, 1);
	struct lac_event_header *header;

	header = bpf_ringbuf_reserve(&events, size, 0);
	if (!header)
		return NULL;
	header->ts_boot_ns = bpf_ktime_get_boot_ns();
	header->seq = seq;
	header->kind = kind;
	header->pad = 0;
	return header;
}

static __always_inline void process_event(__u64 session, __u32 change,
					  __u32 tgid, __u32 parent_tgid)
{
	struct lac_process_event *ev;

	ev = reserve_event(LAC_EVENT_PROCESS, sizeof(*ev));
	if (!ev)
		return;
	ev->session = session;
	ev->change = change;
	ev->tgid = tgid;
	ev->parent_tgid = parent_tgid;
	ev->pad = 0;
	bpf_ringbuf_submit(ev, 0);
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
	if (!record)
		return 0;
	record->session = session;

	if (child->pid == child->tgid)
		process_event(session, LAC_PROCESS_FORK, child->tgid, parent->tgid);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(lac_exec, struct task_struct *task)
{
	__u64 session = session_of(task);

	if (session)
		process_event(session, LAC_PROCESS_EXEC, task->tgid,
			      task->real_parent->tgid);
	return 0;
}

/*
 * Reported when the thread-group leader exits. A leader can exit while its
 * other threads live on; lacd copes by starting over if it hears from the
 * process again.
 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(lac_exit, struct task_struct *task)
{
	__u64 session;

	if (task->pid != task->tgid)
		return 0;
	session = session_of(task);
	if (session)
		process_event(session, LAC_PROCESS_EXIT, task->tgid,
			      task->real_parent->tgid);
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
	struct task_struct *actor;
	struct lac_access_event *ev;
	struct mm_struct *mm;
	struct file *exe;
	__u64 pid_tgid;

	if (!target_session)
		return ret;
	pid_tgid = bpf_get_current_pid_tgid();
	if (is_lacd(pid_tgid >> 32))
		return ret;

	ev = reserve_event(LAC_EVENT_ACCESS, sizeof(*ev));
	if (!ev)
		return ret;

	actor = bpf_get_current_task_btf();
	ev->target_session = target_session;
	ev->actor_session = session_of(actor);
	ev->actor_start_ns = actor->group_leader->start_boottime;
	ev->actor_exe_ino = 0;
	ev->actor_exe_dev = 0;
	mm = actor->mm;
	exe = mm ? mm->exe_file : NULL;
	if (exe) {
		ev->actor_exe_ino = exe->f_inode->i_ino;
		ev->actor_exe_dev = exe->f_inode->i_sb->s_dev;
	}
	ev->mode = mode;
	ev->actor_tgid = pid_tgid >> 32;
	ev->actor_pid = (__u32)pid_tgid;
	ev->actor_ppid = actor->real_parent->tgid;
	ev->actor_uid = (__u32)bpf_get_current_uid_gid();
	ev->target_tgid = child->tgid;
	ev->pad = 0;
	bpf_get_current_comm(ev->actor_comm, sizeof(ev->actor_comm));
	bpf_ringbuf_submit(ev, 0);

	return ret;
}

/*
 * Tells lacd that the calling process, if it is part of a game, is changing
 * what it can execute.
 *
 * A JIT compiler does this thousands of times a second, so everything but a
 * file being mapped is limited to one event per process per interval. lacd
 * looks at the address space again after the interval has passed, so what a
 * suppressed event would have pointed at is still found.
 */
static __always_inline void exec_map_event(__u32 flags)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct lac_task *record = record_of(task);
	struct lac_map_event *ev;
	__u32 suppressed = 0;
	__u64 pid_tgid;
	__u64 now;

	if (!record)
		return;

	if (flags & (LAC_MAP_ANONYMOUS | LAC_MAP_MPROTECT)) {
		now = bpf_ktime_get_boot_ns();
		if (now - record->last_map_event_ns < MAP_EVENT_INTERVAL_NS) {
			record->suppressed_map_events++;
			return;
		}
		record->last_map_event_ns = now;
		suppressed = record->suppressed_map_events;
		record->suppressed_map_events = 0;
	}

	ev = reserve_event(LAC_EVENT_EXEC_MAP, sizeof(*ev));
	if (!ev)
		return;
	pid_tgid = bpf_get_current_pid_tgid();
	ev->session = record->session;
	ev->tgid = pid_tgid >> 32;
	ev->pid = (__u32)pid_tgid;
	ev->flags = flags;
	ev->suppressed = suppressed;
	bpf_ringbuf_submit(ev, 0);
}

/* A new executable mapping: a library being loaded, or memory for new code. */
SEC("lsm/mmap_file")
int BPF_PROG(lac_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	__u32 map_flags = 0;

	if (!(prot & PROT_EXEC))
		return ret;
	if (!file)
		map_flags |= LAC_MAP_ANONYMOUS;
	if (prot & PROT_WRITE)
		map_flags |= LAC_MAP_WRITABLE;
	exec_map_event(map_flags);
	return ret;
}

/*
 * Existing memory becoming executable, which is how written or patched code
 * is made to run, or executable memory becoming writable as well.
 */
SEC("lsm/file_mprotect")
int BPF_PROG(lac_file_mprotect, struct vm_area_struct *vma,
	     unsigned long reqprot, unsigned long prot, int ret)
{
	unsigned long vm_flags = vma->vm_flags;
	__u32 map_flags = LAC_MAP_MPROTECT;

	if (!(prot & PROT_EXEC))
		return ret;
	if ((vm_flags & VM_EXEC) && (!(prot & PROT_WRITE) || (vm_flags & VM_WRITE)))
		return ret;

	if (!vma->vm_file)
		map_flags |= LAC_MAP_ANONYMOUS;
	if (prot & PROT_WRITE)
		map_flags |= LAC_MAP_WRITABLE;
	exec_map_event(map_flags);
	return ret;
}

/*
 * Writes one lac_vma_record for each executable mapping of the task lacd
 * pointed the iterator at. This is the kernel's own list, the one behind
 * /proc/<pid>/maps, so it also covers what was mapped before the game
 * registered. It reads which files are mapped and where, never what the
 * memory holds.
 */
SEC("iter/task_vma")
int lac_dump_exec_vmas(struct bpf_iter__task_vma *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct vm_area_struct *vma = ctx->vma;
	struct lac_vma_record record = {};
	struct super_block *sb;
	struct inode *inode;
	struct file *file;

	if (!vma || !(vma->vm_flags & VM_EXEC))
		return 0;

	file = vma->vm_file;
	/* Kernel-provided pages such as the vDSO have operations but no file. */
	if (!file && vma->vm_ops)
		return 0;

	record.start = vma->vm_start;
	record.end = vma->vm_end;
	if (vma->vm_flags & VM_WRITE)
		record.flags |= LAC_VMA_WRITABLE;

	if (file) {
		inode = file->f_inode;
		sb = inode->i_sb;
		record.flags |= LAC_VMA_FILE;
		record.ino = inode->i_ino;
		record.dev = sb->s_dev;
		if (inode->i_nlink == 0)
			record.flags |= LAC_VMA_DELETED;
		/*
		 * memfd and shared anonymous memory live on a tmpfs the kernel
		 * mounts for itself. A file in /tmp or /dev/shm does not, and
		 * counts as a file even after it is deleted.
		 */
		if ((sb->s_flags & SB_KERNMOUNT) &&
		    (sb->s_magic == TMPFS_MAGIC || sb->s_magic == HUGETLBFS_MAGIC))
			record.flags |= LAC_VMA_MEMORY;
	}

	bpf_seq_write(seq, &record, sizeof(record));
	return 0;
}
