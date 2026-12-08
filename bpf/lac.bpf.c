// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel side of lac. Report-only: no hook ever denies anything.
 *
 * This file must not read user memory. Hooks are chosen so that everything
 * reported comes from kernel objects; tools/check-bpf-no-usermem enforces it
 * on the compiled object.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "lac_event.h"

char LICENSE[] SEC("license") = "GPL";

/* Not in vmlinux.h: these are macros in the kernel headers. */
#define AF_UNIX    1
#define SOCK_DGRAM 2
/* From include/linux/ptrace.h. */
#define PTRACE_MODE_ATTACH 0x02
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

/* Which process has already been reported for which kernel interface. */
struct kernel_access_key {
	__u32 tgid;
	__u32 access;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct kernel_access_key);
	__type(value, __u64); /* the process's start time */
} kernel_access_seen SEC(".maps");

/* The file a thread has handed to the kernel as a module; see lac_module_load. */
struct module_file {
	__u64 ino;
	__u64 size;
	__s64 ctime_sec;
	__s32 path_len;
	__u32 ctime_nsec;
	char path[LAC_PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 64);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct module_file);
} module_files SEC(".maps");

/* Which process has already been reported for looking at which. */
struct read_key {
	__u32 actor_tgid;
	__u32 target_tgid;
};

struct read_seen {
	/* Start times, which tell a process from a later one with its id. */
	__u64 actor_start_ns;
	__u64 target_start_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct read_key);
	__type(value, struct read_seen);
} reads_seen SEC(".maps");

/* The session of the process that made a unix socket listen. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} listening_sockets SEC(".maps");

/*
 * A unix datagram socket that a process of a session made, and that
 * process. Datagram sockets do not listen, so they are marked when made.
 */
struct datagram_owner {
	__u64 session;
	__u32 tgid;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct datagram_owner);
} datagram_sockets SEC(".maps");

/*
 * Which process has already been reported for connecting to which session,
 * by which type of socket.
 */
struct connect_key {
	__u64 session;
	__u32 tgid;
	__u32 socket_type;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct connect_key);
	__type(value, __u64); /* the process's start time */
} connect_seen SEC(".maps");

/* Which session has already been reported for connecting to which process. */
struct connect_out_key {
	__u64 session;
	__u32 listener_tgid;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct connect_out_key);
	__type(value, __u64); /* the listener's start time */
} connect_out_seen SEC(".maps");

/* Indexed by enum lac_counter. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LAC_COUNTER_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __u64 next_seq;

extern struct task_struct *bpf_task_from_pid(s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *p) __ksym;

static __always_inline void count(__u32 which)
{
	__u64 *value = bpf_map_lookup_elem(&counters, &which);

	if (value)
		__sync_fetch_and_add(value, 1);
}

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
	if (!header) {
		count(LAC_COUNTER_DROPPED);
		return NULL;
	}
	header->ts_boot_ns = bpf_ktime_get_boot_ns();
	header->seq = seq;
	header->kind = kind;
	header->pad = 0;
	return header;
}

/* Describes the calling process. */
static __always_inline void fill_actor(struct lac_actor *actor)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct mm_struct *mm = task->mm;
	struct file *exe = mm ? mm->exe_file : NULL;

	actor->start_ns = task->group_leader->start_boottime;
	actor->exe_ino = 0;
	actor->exe_dev = 0;
	if (exe) {
		actor->exe_ino = exe->f_inode->i_ino;
		actor->exe_dev = exe->f_inode->i_sb->s_dev;
	}
	actor->tgid = pid_tgid >> 32;
	actor->pid = (__u32)pid_tgid;
	actor->ppid = task->real_parent->tgid;
	actor->uid = (__u32)bpf_get_current_uid_gid();
	actor->pad = 0;
	bpf_get_current_comm(actor->comm, sizeof(actor->comm));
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
 *
 * Asking for the power to change a process is reported every time. Looking
 * at one is what the tools that list processes do, over and over, and so
 * does whatever keeps the system's log, to each process that writes to it,
 * lacd among them; that is reported once for each pair of processes.
 */
SEC("lsm/ptrace_access_check")
int BPF_PROG(lac_ptrace_access_check, struct task_struct *child,
	     unsigned int mode, int ret)
{
	struct lac_access_event *ev;
	__u64 target_session;

	/* What lacd does to inspect a process is not reported, only counted. */
	if (is_lacd(bpf_get_current_pid_tgid() >> 32)) {
		count(LAC_COUNTER_PTRACE_ACCESS_CHECK);
		return ret;
	}
	target_session = session_of(child);
	if (!target_session)
		return ret;

	if (!(mode & PTRACE_MODE_ATTACH)) {
		struct read_key key = {
			.actor_tgid = bpf_get_current_pid_tgid() >> 32,
			.target_tgid = child->tgid,
		};
		struct read_seen now = {
			.actor_start_ns = bpf_get_current_task_btf()->group_leader->start_boottime,
			.target_start_ns = child->group_leader->start_boottime,
		};
		struct read_seen *seen = bpf_map_lookup_elem(&reads_seen, &key);

		if (seen && seen->actor_start_ns == now.actor_start_ns &&
		    seen->target_start_ns == now.target_start_ns)
			return ret;
		bpf_map_update_elem(&reads_seen, &key, &now, BPF_ANY);
	}

	ev = reserve_event(LAC_EVENT_ACCESS, sizeof(*ev));
	if (!ev)
		return ret;
	ev->target_session = target_session;
	ev->actor_session = session_of(bpf_get_current_task_btf());
	ev->mode = mode;
	ev->target_tgid = child->tgid;
	fill_actor(&ev->actor);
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

	if (is_lacd(bpf_get_current_pid_tgid() >> 32))
		count(LAC_COUNTER_MMAP_FILE);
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

	if (is_lacd(bpf_get_current_pid_tgid() >> 32))
		count(LAC_COUNTER_FILE_MPROTECT);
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
 * A game process starting to listen on a unix socket. The socket is marked,
 * so that lac_unix_stream_connect knows whose it is.
 */
SEC("lsm/socket_listen")
int BPF_PROG(lac_socket_listen, struct socket *sock, int backlog, int ret)
{
	__u64 session = session_of(bpf_get_current_task_btf());
	struct sock *sk = sock->sk;

	if (!session || !sk || sk->__sk_common.skc_family != AF_UNIX)
		return ret;
	/* Whatever registers connects to lacd's own socket. */
	if (is_lacd(bpf_get_current_pid_tgid() >> 32))
		return ret;
	bpf_sk_storage_get(&listening_sockets, sk, &session,
			   BPF_SK_STORAGE_GET_F_CREATE);
	return ret;
}

/*
 * Reports the calling process for reaching a socket of `session` from
 * outside it, once per process, session and type of socket.
 */
static __always_inline void connect_event(__u64 session, __u64 actor_session,
					  __u32 listener_tgid, __u32 socket_type)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct lac_connect_event *ev;
	struct connect_key key = {};
	__u64 start_ns;
	__u64 *seen;

	key.session = session;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	key.socket_type = socket_type;
	start_ns = task->group_leader->start_boottime;
	seen = bpf_map_lookup_elem(&connect_seen, &key);
	if (seen && *seen == start_ns)
		return;
	bpf_map_update_elem(&connect_seen, &key, &start_ns, BPF_ANY);

	ev = reserve_event(LAC_EVENT_CONNECT, sizeof(*ev));
	if (!ev)
		return;
	fill_actor(&ev->actor);
	ev->target_session = session;
	ev->actor_session = actor_session;
	ev->listener_tgid = listener_tgid;
	ev->socket_type = socket_type;
	bpf_ringbuf_submit(ev, 0);
}

/*
 * The process that made a unix socket listen, which the kernel keeps in the
 * socket, or NULL if it is gone. It must be released.
 */
static __always_inline struct task_struct *listener_task(struct pid *listener)
{
	struct task_struct *task;

	if (!listener)
		return NULL;
	task = bpf_task_from_pid(listener->numbers[0].nr);
	if (!task)
		return NULL;
	/* The number may have gone to another process since. */
	if (task->thread_pid != listener) {
		bpf_task_release(task);
		return NULL;
	}
	return task;
}

/* Describes a process other than the calling one. */
static __always_inline void describe_task(struct lac_actor *actor,
					  struct task_struct *task)
{
	struct mm_struct *mm = task->mm;
	struct file *exe = mm ? mm->exe_file : NULL;

	actor->start_ns = task->group_leader->start_boottime;
	if (exe) {
		actor->exe_ino = exe->f_inode->i_ino;
		actor->exe_dev = exe->f_inode->i_sb->s_dev;
	}
	actor->tgid = task->tgid;
	actor->pid = task->pid;
	actor->ppid = task->real_parent->tgid;
	actor->uid = BPF_CORE_READ(task, real_cred, uid.val);
	bpf_probe_read_kernel_str(actor->comm, sizeof(actor->comm), task->comm);
}

/*
 * Reports that a process of `session` connected to a socket that a process
 * outside it listens on, once per session and listening process.
 */
static __always_inline void connect_out_event(__u64 session, __u64 listener_session,
					      __u32 listener_tgid,
					      struct task_struct *listener,
					      __u32 socket_type)
{
	struct connect_out_key key = {};
	struct lac_connect_out_event *ev;
	__u64 start_ns = 0;
	__u64 *seen;

	key.session = session;
	key.listener_tgid = listener_tgid;
	if (listener)
		start_ns = listener->group_leader->start_boottime;
	seen = bpf_map_lookup_elem(&connect_out_seen, &key);
	if (seen && *seen == start_ns)
		return;
	bpf_map_update_elem(&connect_out_seen, &key, &start_ns, BPF_ANY);

	ev = reserve_event(LAC_EVENT_CONNECT_OUT, sizeof(*ev));
	if (!ev)
		return;
	fill_actor(&ev->actor);
	__builtin_memset(&ev->listener, 0, sizeof(ev->listener));
	ev->listener.tgid = listener_tgid;
	if (listener)
		describe_task(&ev->listener, listener);
	ev->session = session;
	ev->listener_session = listener_session;
	ev->socket_type = socket_type;
	ev->pad = 0;
	bpf_ringbuf_submit(ev, 0);
}

/*
 * A connection between a process of a session and a socket that a process
 * outside it listens on, in either direction.
 *
 * Inward, nothing is wrong with it in itself, but it is how a process gets
 * one that is inside to act for it: under Wine, any program that joins a
 * game's Wine session can ask its server to read and write the game's
 * memory, and the kernel then only sees the server, which belongs to the
 * game, doing it. One event per connecting process and session.
 *
 * Outward, the game asks something outside the session to act for it. If
 * that is a Wine server that was already running when the game started, it
 * can do anything to the game on the game's behalf. One event per session
 * and listening process.
 *
 * A listening socket is the session's if it was marked when it started to
 * listen, or if the process that made it listen is in the session now: it
 * may have registered only after it started listening.
 */
SEC("lsm/unix_stream_connect")
int BPF_PROG(lac_unix_stream_connect, struct sock *sock, struct sock *other,
	     struct sock *newsk, int ret)
{
	struct pid *listener = other->sk_peer_pid;
	__u32 listener_tgid = listener ? listener->numbers[0].nr : 0;
	struct task_struct *owner = NULL;
	__u64 actor_session;
	__u64 *target;
	__u64 session = 0;

	actor_session = session_of(bpf_get_current_task_btf());
	target = bpf_sk_storage_get(&listening_sockets, other, 0, 0);
	if (target && !actor_session) {
		connect_event(*target, 0, listener_tgid, other->sk_type);
		return ret;
	}
	if (!target && !actor_session && !listener)
		return ret;

	owner = listener_task(listener);
	/* Whatever registers connects to lacd's own socket. */
	if (owner && is_lacd(owner->tgid)) {
		bpf_task_release(owner);
		return ret;
	}
	if (target) {
		session = *target;
	} else if (owner) {
		session = session_of(owner);
		/* So that the next connect finds it marked. */
		if (session)
			bpf_sk_storage_get(&listening_sockets, other, &session,
					   BPF_SK_STORAGE_GET_F_CREATE);
	}
	if (session != actor_session) {
		if (session)
			connect_event(session, actor_session, listener_tgid, other->sk_type);
		if (actor_session && listener_tgid)
			connect_out_event(actor_session, session, listener_tgid, owner,
					  other->sk_type);
	}
	if (owner)
		bpf_task_release(owner);
	return ret;
}

/* A game process making a unix datagram socket, which is marked as its own. */
SEC("lsm/socket_post_create")
int BPF_PROG(lac_socket_post_create, struct socket *sock, int family, int type,
	     int protocol, int kern, int ret)
{
	struct datagram_owner owner = {};
	struct sock *sk = sock->sk;

	if (ret || kern || family != AF_UNIX || sock->type != SOCK_DGRAM || !sk)
		return ret;
	owner.session = session_of(bpf_get_current_task_btf());
	owner.tgid = bpf_get_current_pid_tgid() >> 32;
	if (!owner.session || is_lacd(owner.tgid))
		return ret;
	bpf_sk_storage_get(&datagram_sockets, sk, &owner,
			   BPF_SK_STORAGE_GET_F_CREATE);
	return ret;
}

/*
 * A datagram being sent to a unix socket, or a datagram socket being
 * connected to one: the kernel asks this on connect() and on every send.
 * A process from outside a session sending to a game's datagram socket is
 * reported like a connect, once per process and session.
 */
SEC("lsm/unix_may_send")
int BPF_PROG(lac_unix_may_send, struct socket *sock, struct socket *other, int ret)
{
	struct datagram_owner *owner;
	struct sock *sk = other->sk;
	__u64 actor_session;

	if (!sk)
		return ret;
	owner = bpf_sk_storage_get(&datagram_sockets, sk, 0, 0);
	if (!owner)
		return ret;
	actor_session = session_of(bpf_get_current_task_btf());
	if (actor_session == owner->session)
		return ret;
	connect_event(owner->session, actor_session, owner->tgid, SOCK_DGRAM);
	return ret;
}

/*
 * A performance-monitoring event aimed at a game: sampling it, counting in
 * it, or a hardware breakpoint on its memory. A process with CAP_PERFMON
 * gets these without the access check that lac_ptrace_access_check sees.
 *
 * User-space probes are reported whatever they are aimed at, because a probe
 * is placed on a file and then fires in every process that runs it.
 */
SEC("lsm/perf_event_alloc")
int BPF_PROG(lac_perf_event_alloc, struct perf_event *event, int ret)
{
	struct task_struct *target = event->hw.target;
	__u32 type = event->attr.type;
	struct lac_perf_event *ev;
	struct lac_config *cfg;
	__u64 target_session = 0;
	__u32 target_tgid = 0;
	__u32 key = 0;

	if (is_lacd(bpf_get_current_pid_tgid() >> 32)) {
		count(LAC_COUNTER_PERF_EVENT_ALLOC);
		return ret;
	}
	if (target) {
		target_session = session_of(target);
		if (target_session)
			target_tgid = target->tgid;
	}
	if (!target_session) {
		cfg = bpf_map_lookup_elem(&lac_config, &key);
		if (!cfg || !cfg->uprobe_type || cfg->uprobe_type != type)
			return ret;
	}

	ev = reserve_event(LAC_EVENT_PERF, sizeof(*ev));
	if (!ev)
		return ret;
	fill_actor(&ev->actor);
	ev->target_session = target_session;
	ev->actor_session = session_of(bpf_get_current_task_btf());
	ev->config = event->attr.config;
	ev->target_tgid = target_tgid;
	ev->type = type;
	ev->bp_type = type == PERF_TYPE_BREAKPOINT ? event->attr.bp_type : 0;
	ev->pad = 0;
	bpf_ringbuf_submit(ev, 0);
	return ret;
}

/*
 * A file being read by the kernel as a module. The module's name is not
 * known yet, so this only remembers the file for lac_module_load, which runs
 * in the same thread once the module has been accepted.
 */
SEC("lsm/kernel_read_file")
int BPF_PROG(lac_kernel_read_file, struct file *file,
	     enum kernel_read_file_id id, bool contents, int ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct module_file remembered = {};
	struct inode *inode;
	bool is_module;

	is_module = id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE);
	if (bpf_core_enum_value_exists(enum kernel_read_file_id, READING_MODULE_COMPRESSED) &&
	    id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE_COMPRESSED))
		is_module = true;
	if (!is_module)
		return ret;

	inode = file->f_inode;
	remembered.ino = inode->i_ino;
	remembered.size = inode->i_size;
	/*
	 * The change time lets lacd tell whether the file it hashes later is
	 * still what the kernel read. Kernels before 6.11 keep it elsewhere;
	 * there it stays 0 and lacd compares the rest. The top bits of the
	 * nanoseconds are flags on newer kernels.
	 */
	if (bpf_core_field_exists(inode->i_ctime_sec)) {
		remembered.ctime_sec = inode->i_ctime_sec;
		remembered.ctime_nsec = inode->i_ctime_nsec & 0x3fffffff;
	}
	remembered.path_len = bpf_d_path(&file->f_path, remembered.path,
					 sizeof(remembered.path));
	bpf_map_update_elem(&module_files, &pid_tgid, &remembered, BPF_ANY);
	return ret;
}

/*
 * A module being loaded from memory instead of from a file. Forget any file
 * this thread offered before: a load that failed after the file was read
 * must not lend its file to the module that follows.
 */
SEC("lsm/kernel_load_data")
int BPF_PROG(lac_kernel_load_data, enum kernel_load_data_id id, bool contents,
	     int ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (id == bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		bpf_map_delete_elem(&module_files, &pid_tgid);
	return ret;
}

/* A module passed the kernel's checks and is about to be initialised. */
SEC("tp_btf/module_load")
int BPF_PROG(lac_module_load, struct module *mod)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct lac_module_event *ev;
	struct module_file *file;

	ev = reserve_event(LAC_EVENT_MODULE, sizeof(*ev));
	if (!ev)
		return 0;
	fill_actor(&ev->actor);
	ev->taints = mod->taints;
	ev->file_ino = 0;
	ev->file_size = 0;
	ev->file_ctime_sec = 0;
	ev->flags = 0;
	ev->path_len = 0;
	ev->file_ctime_nsec = 0;
	ev->pad = 0;
	__builtin_memcpy(ev->name, mod->name, sizeof(ev->name));
	__builtin_memset(ev->path, 0, sizeof(ev->path));

	file = bpf_map_lookup_elem(&module_files, &pid_tgid);
	if (file) {
		ev->flags |= LAC_MODULE_FROM_FILE;
		ev->file_ino = file->ino;
		ev->file_size = file->size;
		ev->file_ctime_sec = file->ctime_sec;
		ev->file_ctime_nsec = file->ctime_nsec;
		ev->path_len = file->path_len;
		__builtin_memcpy(ev->path, file->path, sizeof(ev->path));
		bpf_map_delete_elem(&module_files, &pid_tgid);
	}
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/*
 * A module leaving the kernel. Together with lac_module_load this lets lacd
 * know which modules ought to be loaded, to compare with what the kernel's
 * lists say.
 */
SEC("tp_btf/module_free")
int BPF_PROG(lac_module_free, struct module *mod)
{
	struct lac_module_free_event *ev;

	ev = reserve_event(LAC_EVENT_MODULE_FREE, sizeof(*ev));
	if (!ev)
		return 0;
	fill_actor(&ev->actor);
	__builtin_memcpy(ev->name, mod->name, sizeof(ev->name));
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/*
 * An eBPF program being loaded. Programs can read the memory of any process,
 * so what else is loaded matters as much as which modules are.
 *
 * Returns 0 instead of the verdict it was given, unlike the other hooks:
 * the kernel has added arguments to this hook over time, so where the
 * verdict sits is not fixed. It is always 0 by the time a program runs.
 */
SEC("lsm/bpf_prog_load")
int BPF_PROG(lac_bpf_prog_load, struct bpf_prog *prog, union bpf_attr *attr)
{
	struct lac_bpf_prog_event *ev;

	if (is_lacd(bpf_get_current_pid_tgid() >> 32)) {
		count(LAC_COUNTER_BPF_PROG_LOAD);
		return 0;
	}

	ev = reserve_event(LAC_EVENT_BPF_PROG, sizeof(*ev));
	if (!ev)
		return 0;
	fill_actor(&ev->actor);
	ev->prog_type = attr->prog_type;
	ev->attach_type = attr->expected_attach_type;
	__builtin_memcpy(ev->name, attr->prog_name, sizeof(ev->name));
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* The kernel's number for a lockdown reason on the running kernel. */
#define LOCKDOWN(reason) bpf_core_enum_value(enum lockdown_reason, reason)

static __always_inline __u32 kernel_access_of(enum lockdown_reason what)
{
	if (what == LOCKDOWN(LOCKDOWN_DEV_MEM))
		return LAC_KERNEL_DEV_MEM;
	if (what == LOCKDOWN(LOCKDOWN_KCORE))
		return LAC_KERNEL_KCORE;
	if (what == LOCKDOWN(LOCKDOWN_MSR))
		return LAC_KERNEL_MSR;
	if (what == LOCKDOWN(LOCKDOWN_IOPORT))
		return LAC_KERNEL_IOPORT;
	if (what == LOCKDOWN(LOCKDOWN_PCI_ACCESS))
		return LAC_KERNEL_PCI_ACCESS;
	if (what == LOCKDOWN(LOCKDOWN_KEXEC))
		return LAC_KERNEL_KEXEC;
	if (what == LOCKDOWN(LOCKDOWN_MODULE_SIGNATURE))
		return LAC_KERNEL_UNSIGNED_MODULE;
	if (what == LOCKDOWN(LOCKDOWN_KPROBES))
		return LAC_KERNEL_KPROBES;
	if (what == LOCKDOWN(LOCKDOWN_BPF_READ_KERNEL))
		return LAC_KERNEL_BPF_READ_KERNEL;
	if (what == LOCKDOWN(LOCKDOWN_BPF_WRITE_USER))
		return LAC_KERNEL_BPF_WRITE_USER;
	if (what == LOCKDOWN(LOCKDOWN_DBG_READ_KERNEL))
		return LAC_KERNEL_DEBUGGER_READ;
	if (what == LOCKDOWN(LOCKDOWN_DBG_WRITE_KERNEL))
		return LAC_KERNEL_DEBUGGER_WRITE;
	if (what == LOCKDOWN(LOCKDOWN_ACPI_TABLES))
		return LAC_KERNEL_ACPI_TABLES;
	if (what == LOCKDOWN(LOCKDOWN_MMIOTRACE))
		return LAC_KERNEL_MMIOTRACE;
	return 0;
}

/*
 * The kernel asks this before every operation that kernel lockdown can
 * forbid, whether or not lockdown is on. The lockdown module is asked first,
 * so this only runs for operations it let through. It is the kernel's own
 * list of ways to reach kernel or physical memory, which makes it one place
 * to see /dev/mem, /proc/kcore, MSR writes, raw port and PCI access, and
 * kexec. The rest of that list (debugfs, tracefs and so on) is ignored.
 */
SEC("lsm/locked_down")
int BPF_PROG(lac_locked_down, enum lockdown_reason what, int ret)
{
	struct lac_kernel_access_event *ev;
	struct kernel_access_key key = {};
	struct task_struct *task;
	__u64 start_ns;
	__u64 *seen;

	key.access = kernel_access_of(what);
	if (!key.access)
		return ret;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	if (is_lacd(key.tgid))
		return ret;

	task = bpf_get_current_task_btf();
	start_ns = task->group_leader->start_boottime;
	seen = bpf_map_lookup_elem(&kernel_access_seen, &key);
	if (seen && *seen == start_ns)
		return ret;
	bpf_map_update_elem(&kernel_access_seen, &key, &start_ns, BPF_ANY);

	ev = reserve_event(LAC_EVENT_KERNEL_ACCESS, sizeof(*ev));
	if (!ev)
		return ret;
	fill_actor(&ev->actor);
	ev->access = key.access;
	ev->pad = 0;
	bpf_ringbuf_submit(ev, 0);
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

/*
 * Writes one lac_task_record for each process the kernel knows of. lacd
 * compares this with the processes that /proc lists.
 */
SEC("iter/task")
int lac_dump_tasks(struct bpf_iter__task *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct lac_task_record record = {};
	struct lac_task *session;

	/* Threads are visited too; /proc lists processes. */
	if (!task || task->pid != task->tgid)
		return 0;

	session = bpf_task_storage_get(&protected_tasks, task, 0, 0);
	record.start_ns = task->start_boottime;
	record.session = session ? session->session : 0;
	record.tgid = task->tgid;
	bpf_seq_write(seq, &record, sizeof(record));
	return 0;
}

/*
 * Writes one lac_prog_record for each eBPF program that is loaded, which is
 * how lacd learns of the ones loaded before it started.
 */
SEC("iter/bpf_prog")
int lac_dump_bpf_progs(struct bpf_iter__bpf_prog *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct bpf_prog *prog = ctx->prog;
	struct lac_prog_record record = {};
	struct bpf_prog_aux *aux;

	if (!prog)
		return 0;

	aux = prog->aux;
	record.load_time_ns = aux->load_time;
	record.id = aux->id;
	record.prog_type = prog->type;
	record.attach_type = prog->expected_attach_type;
	record.uid = aux->user->uid.val;
	__builtin_memcpy(record.name, aux->name, sizeof(record.name));
	bpf_seq_write(seq, &record, sizeof(record));
	return 0;
}
