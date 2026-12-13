// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel side of lac. Report-only: no hook ever denies anything.
 *
 * This file must not read user memory. Hooks are chosen so that everything
 * reported comes from kernel objects; tools/check-bpf-no-usermem enforces it
 * on the compiled object.
 */
/* Declared below, as vmlinux.h made by an older bpftool would not have them. */
#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "lac_event.h"

char LICENSE[] SEC("license") = "GPL";

/* Linux 6.12. The kernel only offers these to LSM programs. */
extern struct file *bpf_get_task_exe_file(struct task_struct *task) __ksym;
extern void bpf_put_file(struct file *file) __ksym;
extern int bpf_path_d_path(const struct path *path, char *buf, size_t buf__sz) __ksym;
extern void *bpf_rdonly_cast(const void *obj__ign, __u32 btf_id__k) __ksym;

/* Not in vmlinux.h: these are macros in the kernel headers. */
#define AF_UNIX    1
#define SOCK_DGRAM 2
#define ENOENT     2
#define EOPNOTSUPP 95
#define CAP_SYS_MODULE 16
#define CAP_SYS_ADMIN 21
/* From include/linux/ptrace.h. */
#define PTRACE_MODE_ATTACH 0x02
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4
#define MAP_SHARED 0x1 /* also set in MAP_SHARED_VALIDATE */
#define VM_WRITE   0x2
#define VM_EXEC    0x4
#define VM_SHARED  0x8
#define MAY_WRITE   0x2
/* Their values follow from O_RDONLY, O_WRONLY and O_RDWR (see OPEN_FMODE). */
#define FMODE_READ  0x1
#define FMODE_WRITE 0x2
#define TMPFS_MAGIC     0x01021994
#define HUGETLBFS_MAGIC 0x958458f6
#define SB_KERNMOUNT    (1UL << 22)
/* The filesystem of the kernel's anonymous files, where users make none. */
#define ANON_INODE_FS_MAGIC 0x09041934

/* At most one mapping event per process in this long; see exec_map_event. */
#define MAP_EVENT_INTERVAL_NS 1000000000ULL
/* A change to a mapped file that goes on is reported again after this long. */
#define FILE_CHANGE_INTERVAL_NS 1000000000ULL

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

/*
 * Where an event that ends in a path is put together, so that it takes only
 * as much of the ring buffer as the path needs. The largest such event is a
 * module_load.
 */
struct path_event_space {
	/* Set while a program on this CPU uses the space. */
	__u32 busy;
	__u32 pad;
	char data[sizeof(struct lac_module_event) + LAC_PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_event_space);
} path_event_space SEC(".maps");

/*
 * The program of a thread that is loading or removing a module, noted when
 * the kernel checks that it may (CAP_SYS_MODULE). The module_load and
 * module_free tracepoints cannot ask for it themselves.
 */
struct module_actor {
	struct lac_file_id exe;
	__s32 path_len;
	__u32 pad;
	char path[LAC_PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct module_actor);
} module_actors SEC(".maps");

/*
 * The program of a thread that is using a way into kernel memory, noted by
 * lac_note_locked_down for lac_locked_down, which cannot ask for it itself.
 * Only there if the LSMs before the BPF one let the operation through.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct module_actor);
} kernel_access_actors SEC(".maps");

/*
 * Which process has already been reported for which kernel interface, and
 * with which verdict: a refused attempt and a later allowed one are both
 * reported.
 */
struct kernel_access_key {
	__u32 tgid;
	__u32 access;
	__u32 refused;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct kernel_access_key);
	__type(value, __u64); /* the process's start time */
} kernel_access_seen SEC(".maps");

/*
 * The file a thread has handed to the kernel as a module; see
 * lac_module_load. Kept with the thread, so that the path, up to PATH_MAX,
 * is written straight into it rather than on the stack.
 */
struct module_file {
	__u64 ino;
	__u64 size;
	__s64 ctime_sec;
	__s32 path_len;
	__u32 ctime_nsec;
	char path[LAC_PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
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

/*
 * Marks a file that a session has mapped executable, with the sessions that
 * did, so that a change to it is reported to them and to no other. The mark
 * goes away with the inode.
 */
struct mapped_file {
	__u64 sessions[LAC_FILE_SESSIONS];
	/* Mappings by sessions that did not fit, counted. */
	__u32 overflow;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct mapped_file);
} mapped_files SEC(".maps");

/* Which process has already been reported for which change to which file. */
struct file_change_key {
	__u64 ino;
	__u32 dev;
	__u32 tgid;
	__u32 change;
	__u32 pad;
};

struct file_change_seen {
	/* The process's start time. */
	__u64 start_ns;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct file_change_key);
	__type(value, struct file_change_seen);
} file_changes_seen SEC(".maps");

/* Which process has already been reported for probing which file. */
struct uprobe_key {
	__u64 ino;
	__u32 dev;
	__u32 tgid;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct uprobe_key);
	__type(value, __u64); /* the process's start time */
} uprobes_seen SEC(".maps");

/* Which process has already been reported for which kind of CPU-wide event. */
struct perf_key {
	__u64 config;
	__u32 type;
	__u32 tgid;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct perf_key);
	__type(value, __u64); /* the process's start time */
} perf_seen SEC(".maps");

/*
 * lac's own maps, programs and links, which lacd lists here once it has
 * loaded them. They are known by their ids: their names are no help, since
 * another copy of lac, or anything else, can give its own the same ones.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct lac_own_object);
	__type(value, __u8);
} own_objects SEC(".maps");

/*
 * Which process has already been reported for which access to which object,
 * and whether that access could change it: a process that opened a map to
 * read it and then to change it is reported for both.
 */
struct bpf_access_key {
	__u32 tgid;
	__u32 object;
	__u32 id;
	__u32 access;
	__u32 writable;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct bpf_access_key);
	__type(value, __u64); /* the process's start time */
} bpf_access_seen SEC(".maps");

/*
 * The module lac_dump_modules wrote last, for each reading of the iterator
 * that is under way, by the reading's session id, which the kernel never
 * hands out twice. A map rather than a global, so that readings at the same
 * time do not get in each other's way.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct lac_module_record);
} module_readings SEC(".maps");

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

/*
 * Reserves an event that ends in a path and fills in its header; `size` is
 * the size of its struct. The path is written to `size` bytes in, and may be
 * up to LAC_PATH_LEN long. Hand the event to submit_path_event afterwards.
 *
 * The event is put together in this CPU's path_event_space, unless another
 * program that was interrupted on this CPU is using it; then it is reserved
 * in the ring buffer at its largest. NULL if the buffer is full.
 */
static __always_inline void *reserve_path_event(__u32 kind, __u32 size,
						struct path_event_space **space)
{
	struct lac_event_header *header;
	__u32 zero = 0;
	__u64 seq;

	*space = bpf_map_lookup_elem(&path_event_space, &zero);
	if (*space && __sync_val_compare_and_swap(&(*space)->busy, 0, 1) != 0)
		*space = NULL;
	seq = __sync_fetch_and_add(&next_seq, 1);
	if (*space) {
		header = (void *)(*space)->data;
	} else {
		header = bpf_ringbuf_reserve(&events, size + LAC_PATH_LEN, 0);
		if (!header) {
			count(LAC_COUNTER_DROPPED);
			return NULL;
		}
	}
	header->ts_boot_ns = bpf_ktime_get_boot_ns();
	header->seq = seq;
	header->kind = kind;
	header->pad = 0;
	return header;
}

/*
 * Sends an event from reserve_path_event, with `path_len` bytes of path, and
 * says whether it was queued. One reserved in the ring buffer always is; one
 * put together in this CPU's space is copied into the ring buffer here, and
 * is dropped if the buffer is full.
 */
static __always_inline bool submit_path_event(void *ev, __u32 size, __s32 path_len,
					      struct path_event_space *space)
{
	__s32 len = path_len;
	bool queued;

	if (!space) {
		bpf_ringbuf_submit(ev, 0);
		return true;
	}
	/*
	 * One bound at a time, each on the value that is used afterwards: the
	 * verifier cannot follow the compiler's shorter ways of checking both.
	 */
	if (len < 0)
		len = 0;
	barrier_var(len);
	if (len > LAC_PATH_LEN)
		len = LAC_PATH_LEN;
	barrier_var(len);
	queued = bpf_ringbuf_output(&events, space->data, size + len, 0) == 0;
	if (!queued)
		count(LAC_COUNTER_DROPPED);
	space->busy = 0;
	return queued;
}

/*
 * Whether `key` was reported already for the process that started at
 * `start_ns`, in one of the maps of what is reported once per process.
 */
static __always_inline bool reported_before(void *map, const void *key, __u64 start_ns)
{
	__u64 *seen = bpf_map_lookup_elem(map, key);

	return seen && *seen == start_ns;
}

/*
 * Records that `key` was reported, once its event is queued and never
 * before: an event that the full buffer dropped is then reported the next
 * time the same thing happens, rather than never. Two programs can both find
 * no record and both report; a duplicate is better than a lost report.
 */
static __always_inline void mark_reported(void *map, const void *key, const void *value)
{
	bpf_map_update_elem(map, key, value, BPF_ANY);
}

static __always_inline void fill_file_id(struct lac_file_id *id, struct inode *inode)
{
	id->ino = inode->i_ino;
	id->size = inode->i_size;
	/* The top bits of the nanoseconds are flags. */
	id->ctime_sec = inode->i_ctime_sec;
	id->ctime_nsec = inode->i_ctime_nsec & 0x3fffffff;
	id->dev = inode->i_sb->s_dev;
}

/* Describes the calling process, apart from its program. */
static __always_inline void fill_actor_task(struct lac_actor *actor)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	actor->start_ns = task->group_leader->start_boottime;
	__builtin_memset(&actor->exe, 0, sizeof(actor->exe));
	actor->tgid = pid_tgid >> 32;
	actor->pid = (__u32)pid_tgid;
	actor->ppid = task->real_parent->tgid;
	actor->uid = (__u32)bpf_get_current_uid_gid();
	actor->exe_path_len = -ENOENT;
	actor->pad = 0;
	bpf_get_current_comm(actor->comm, sizeof(actor->comm));
}

/*
 * Describes the calling process and its program, whose path goes to `path`.
 * Only for LSM programs. A kernel thread has no program; its path is then
 * -ENOENT.
 */
static __always_inline void fill_actor(struct lac_actor *actor, char *path)
{
	struct file *exe;

	fill_actor_task(actor);
	exe = bpf_get_task_exe_file(bpf_get_current_task_btf());
	if (!exe)
		return;
	fill_file_id(&actor->exe, exe->f_inode);
	actor->exe_path_len = bpf_path_d_path(&exe->f_path, path, LAC_PATH_LEN);
	bpf_put_file(exe);
}

/*
 * fill_actor for a program that is not an LSM program, which cannot read a
 * path: which file the calling process's program is, without its path
 * (-EOPNOTSUPP). A kernel thread has no program; its path is then -ENOENT.
 */
static __always_inline void fill_actor_without_path(struct lac_actor *actor)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct mm_struct *mm;
	struct file *exe;

	fill_actor_task(actor);
	mm = task->mm;
	if (!mm)
		return;
	exe = mm->exe_file;
	if (!exe)
		return;
	fill_file_id(&actor->exe, exe->f_inode);
	actor->exe_path_len = -EOPNOTSUPP;
}

/*
 * fill_actor for a program that is not an LSM program, from the program an
 * LSM program noted for the same call (lac_note_locked_down, lac_mmap_file);
 * or if it did not, because the call was refused before it or the note was
 * not for this call, the program's file without its path (-EOPNOTSUPP).
 */
static __always_inline void fill_noted_actor(struct lac_actor *actor,
					     struct module_actor *noted, char *path)
{
	if (!noted) {
		fill_actor_without_path(actor);
		return;
	}
	fill_actor_task(actor);
	actor->exe = noted->exe;
	actor->exe_path_len = noted->path_len;
	bpf_probe_read_kernel(path, LAC_PATH_LEN, noted->path);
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
 * The kernel asks this while copy_process() builds the new task, before the
 * task gets an id by which anything could look it up, with the task that
 * starts it as current. If the clone fails later, the kernel frees the mark
 * along with the task.
 */
SEC("lsm/task_alloc")
int BPF_PROG(lac_task_alloc, struct task_struct *task, unsigned long clone_flags,
	     int ret)
{
	__u64 session = session_of(bpf_get_current_task_btf());
	struct lac_task *record;

	if (!session)
		return ret;
	record = bpf_task_storage_get(&protected_tasks, task, 0,
				      BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (record)
		record->session = session;
	return ret;
}

/* A new process in a session, once it has its id. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(lac_fork, struct task_struct *parent, struct task_struct *child)
{
	struct lac_task *record;

	if (child->pid != child->tgid)
		return 0;
	record = bpf_task_storage_get(&protected_tasks, child, 0, 0);
	if (record)
		process_event(record->session, LAC_PROCESS_FORK, child->tgid,
			      parent->tgid);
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
	bool once = !(mode & PTRACE_MODE_ATTACH);
	struct path_event_space *space;
	struct lac_access_event *ev;
	struct read_seen now = {};
	struct read_key key = {};
	struct read_seen *seen;
	__u64 target_session;

	/* What lacd does to inspect a process is not reported, only counted. */
	if (is_lacd(bpf_get_current_pid_tgid() >> 32)) {
		count(LAC_COUNTER_PTRACE_ACCESS_CHECK);
		return ret;
	}
	target_session = session_of(child);
	if (!target_session)
		return ret;

	if (once) {
		key.actor_tgid = bpf_get_current_pid_tgid() >> 32;
		key.target_tgid = child->tgid;
		now.actor_start_ns = bpf_get_current_task_btf()->group_leader->start_boottime;
		now.target_start_ns = child->group_leader->start_boottime;
		seen = bpf_map_lookup_elem(&reads_seen, &key);
		if (seen && seen->actor_start_ns == now.actor_start_ns &&
		    seen->target_start_ns == now.target_start_ns)
			return ret;
	}

	ev = reserve_path_event(LAC_EVENT_ACCESS, sizeof(*ev), &space);
	if (!ev)
		return ret;
	ev->target_session = target_session;
	ev->actor_session = session_of(bpf_get_current_task_btf());
	ev->mode = mode;
	ev->target_tgid = child->tgid;
	fill_actor(&ev->actor, (char *)(ev + 1));
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space) && once)
		mark_reported(&reads_seen, &key, &now);

	return ret;
}

/*
 * Reports a change to a file that sessions have mapped executable, to those
 * sessions, unless this process was reported for this change to this file
 * less than FILE_CHANGE_INTERVAL_NS ago.
 */
static __always_inline void report_file_change(struct inode *inode,
					       struct mapped_file *mark,
					       __u32 change)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct lac_file_write_event *ev;
	struct file_change_key key = {};
	struct path_event_space *space;
	struct file_change_seen now;
	struct file_change_seen *seen;

	key.ino = inode->i_ino;
	key.dev = inode->i_sb->s_dev;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	key.change = change;
	now.start_ns = task->group_leader->start_boottime;
	now.last_ns = bpf_ktime_get_boot_ns();
	seen = bpf_map_lookup_elem(&file_changes_seen, &key);
	if (seen && seen->start_ns == now.start_ns &&
	    now.last_ns - seen->last_ns < FILE_CHANGE_INTERVAL_NS)
		return;

	ev = reserve_path_event(LAC_EVENT_MAPPED_FILE_WRITE, sizeof(*ev), &space);
	if (!ev)
		return;
	fill_file_id(&ev->file, inode);
	__builtin_memcpy(ev->sessions, mark->sessions, sizeof(ev->sessions));
	ev->overflow = mark->overflow;
	ev->change = change;
	ev->actor_session = session_of(task);
	fill_actor(&ev->actor, (char *)(ev + 1));
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space))
		mark_reported(&file_changes_seen, &key, &now);
}

/*
 * What every hook that sees a file change does first: one lookup, which
 * finds nothing for a file no session has mapped executable.
 */
static __always_inline void file_change(struct inode *inode, __u32 change)
{
	struct mapped_file *mark;

	mark = bpf_inode_storage_get(&mapped_files, inode, 0, 0);
	if (mark)
		report_file_change(inode, mark, change);
}

/* Adds `session` to the file's mark. */
static __always_inline void mark_mapped_file(struct inode *inode, __u64 session)
{
	struct mapped_file *mark;
	int i;

	mark = bpf_inode_storage_get(&mapped_files, inode, 0,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!mark)
		return;
	for (i = 0; i < LAC_FILE_SESSIONS; i++) {
		if (mark->sessions[i] == session)
			return;
		if (mark->sessions[i] == 0 &&
		    __sync_val_compare_and_swap(&mark->sessions[i], 0, session) == 0)
			break;
		if (mark->sessions[i] == session)
			return;
	}
	if (i == LAC_FILE_SESSIONS) {
		__sync_fetch_and_add(&mark->overflow, 1);
		return;
	}
	/*
	 * A writable shared mapping made earlier changes the file without
	 * anything a hook sees.
	 */
	if (inode->i_mapping->i_mmap_writable.counter > 0)
		report_file_change(inode, mark, LAC_FILE_SHARED_MAPPING_BEFORE);
}

/*
 * memfd and shared anonymous memory live on a tmpfs the kernel mounts for
 * itself. A file in /tmp or /dev/shm does not, and counts as a file even
 * after it is deleted.
 */
static __always_inline bool is_memory_backed(struct super_block *sb)
{
	return (sb->s_flags & SB_KERNMOUNT) &&
	       (sb->s_magic == TMPFS_MAGIC || sb->s_magic == HUGETLBFS_MAGIC);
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
/*
 * `with_path` only where `file` is a trusted pointer: in file_mprotect,
 * vma->vm_file is not one on 6.12, and neither bpf_path_d_path nor bpf_d_path
 * is allowed there.
 */
static __always_inline void exec_map_event(__u32 flags, struct file *file,
					   bool with_path)
{
	bool limited = flags & (LAC_MAP_ANONYMOUS | LAC_MAP_MPROTECT);
	struct task_struct *task = bpf_get_current_task_btf();
	struct lac_task *record = record_of(task);
	struct path_event_space *space;
	struct lac_map_event *ev;
	__u32 suppressed = 0;
	struct inode *inode;
	__u64 pid_tgid;
	__u64 now = 0;

	if (!record)
		return;
	if (file)
		mark_mapped_file(file->f_inode, record->session);

	/*
	 * The interval starts, and the count of suppressed events is cleared,
	 * only once the event is queued: if the buffer was full, the next
	 * event is sent in its place, with the count, and lacd still looks at
	 * the address space again. Threads that pass here together can each
	 * send one; a duplicate is better than nothing.
	 */
	if (limited) {
		now = bpf_ktime_get_boot_ns();
		if (now - record->last_map_event_ns < MAP_EVENT_INTERVAL_NS) {
			record->suppressed_map_events++;
			return;
		}
		suppressed = record->suppressed_map_events;
	}

	ev = reserve_path_event(LAC_EVENT_EXEC_MAP, sizeof(*ev), &space);
	if (!ev)
		return;
	pid_tgid = bpf_get_current_pid_tgid();
	ev->session = record->session;
	ev->tgid = pid_tgid >> 32;
	ev->pid = (__u32)pid_tgid;
	ev->suppressed = suppressed;
	__builtin_memset(&ev->file, 0, sizeof(ev->file));
	ev->path_len = 0;
	ev->pad = 0;
	/*
	 * Which file, so that lacd can report it even if the mapping is gone
	 * by the time lacd looks.
	 */
	if (file) {
		inode = file->f_inode;
		fill_file_id(&ev->file, inode);
		if (inode->i_nlink == 0)
			flags |= LAC_MAP_DELETED;
		if (is_memory_backed(inode->i_sb))
			flags |= LAC_MAP_MEMORY;
		ev->path_len = -EOPNOTSUPP;
		if (with_path)
			ev->path_len = bpf_path_d_path(&file->f_path, (char *)(ev + 1),
						       LAC_PATH_LEN);
	}
	ev->flags = flags;
	if (submit_path_event(ev, sizeof(*ev), ev->path_len, space) && limited) {
		record->last_map_event_ns = now;
		record->suppressed_map_events = 0;
	}
}

static __always_inline void note_map_mmap(struct file *file, unsigned long prot);

/*
 * A new executable mapping: a library being loaded, or memory for new code.
 * Also one of lac's maps being mapped, by a process other than lacd.
 */
SEC("lsm/mmap_file")
int BPF_PROG(lac_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	__u32 map_flags = 0;

	if (is_lacd(bpf_get_current_pid_tgid() >> 32))
		count(LAC_COUNTER_MMAP_FILE);
	/*
	 * `file` is NULL for anonymous memory, but 6.12 treats the arguments of
	 * LSM hooks as never NULL and drops checks like `if (file)` when it
	 * loads the program. A copy cast to an untrusted pointer is checked as
	 * written; from here on `file` is NULL or a real file.
	 */
	if (!bpf_rdonly_cast(file, bpf_core_type_id_kernel(struct file)))
		file = NULL;
	if (file && (prot & PROT_WRITE) && (flags & MAP_SHARED))
		file_change(file->f_inode, LAC_FILE_SHARED_MAPPING);
	if (file && (flags & MAP_SHARED))
		note_map_mmap(file, prot);
	if (!(prot & PROT_EXEC))
		return ret;
	if (!file)
		map_flags |= LAC_MAP_ANONYMOUS;
	if (prot & PROT_WRITE)
		map_flags |= LAC_MAP_WRITABLE;
	exec_map_event(map_flags, file, true);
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
	struct file *file = vma->vm_file;
	__u32 map_flags = LAC_MAP_MPROTECT;

	if (is_lacd(bpf_get_current_pid_tgid() >> 32))
		count(LAC_COUNTER_FILE_MPROTECT);
	if (file && (prot & PROT_WRITE) && (vm_flags & VM_SHARED))
		file_change(file->f_inode, LAC_FILE_SHARED_MAPPING);
	if (!(prot & PROT_EXEC))
		return ret;
	if ((vm_flags & VM_EXEC) && (!(prot & PROT_WRITE) || (vm_flags & VM_WRITE)))
		return ret;

	if (!file)
		map_flags |= LAC_MAP_ANONYMOUS;
	if (prot & PROT_WRITE)
		map_flags |= LAC_MAP_WRITABLE;
	exec_map_event(map_flags, file, false);
	return ret;
}

/*
 * A file opened for writing. The kernel refuses this for a running
 * program's own file, but not for a library mapped with mmap.
 */
SEC("lsm/file_open")
int BPF_PROG(lac_file_open, struct file *file, int ret)
{
	if (file->f_mode & FMODE_WRITE)
		file_change(file->f_inode, LAC_FILE_OPEN);
	return ret;
}

/*
 * The kernel asks this before every read and write of a file, and before
 * fallocate. A write through a descriptor opened before the file was
 * mapped is only seen here.
 */
SEC("lsm/file_permission")
int BPF_PROG(lac_file_permission, struct file *file, int mask, int ret)
{
	if (mask & MAY_WRITE)
		file_change(file->f_inode, LAC_FILE_WRITE);
	return ret;
}

/* truncate(2), and open with O_TRUNC on older kernels. */
SEC("lsm/path_truncate")
int BPF_PROG(lac_path_truncate, const struct path *path, int ret)
{
	struct inode *inode = path->dentry->d_inode;

	if (inode)
		file_change(inode, LAC_FILE_TRUNCATE);
	return ret;
}

/* ftruncate(2), and open with O_TRUNC. */
SEC("lsm/file_truncate")
int BPF_PROG(lac_file_truncate, struct file *file, int ret)
{
	file_change(file->f_inode, LAC_FILE_TRUNCATE);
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
	struct path_event_space *space;
	struct lac_connect_event *ev;
	struct connect_key key = {};
	__u64 start_ns;

	key.session = session;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	key.socket_type = socket_type;
	start_ns = task->group_leader->start_boottime;
	if (reported_before(&connect_seen, &key, start_ns))
		return;

	ev = reserve_path_event(LAC_EVENT_CONNECT, sizeof(*ev), &space);
	if (!ev)
		return;
	fill_actor(&ev->actor, (char *)(ev + 1));
	ev->target_session = session;
	ev->actor_session = actor_session;
	ev->listener_tgid = listener_tgid;
	ev->socket_type = socket_type;
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space))
		mark_reported(&connect_seen, &key, &start_ns);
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

/*
 * Describes a process other than the calling one, and its program, whose
 * path goes to `path`, as fill_actor does for the calling one. Only for LSM
 * programs, and `task` must be one the program holds a reference to.
 */
static __always_inline void describe_task(struct lac_actor *actor,
					  struct task_struct *task, char *path)
{
	struct file *exe;

	actor->start_ns = task->group_leader->start_boottime;
	actor->tgid = task->tgid;
	actor->pid = task->pid;
	actor->ppid = task->real_parent->tgid;
	actor->uid = BPF_CORE_READ(task, real_cred, uid.val);
	bpf_probe_read_kernel_str(actor->comm, sizeof(actor->comm), task->comm);
	exe = bpf_get_task_exe_file(task);
	if (!exe)
		return;
	fill_file_id(&actor->exe, exe->f_inode);
	actor->exe_path_len = bpf_path_d_path(&exe->f_path, path, LAC_PATH_LEN);
	bpf_put_file(exe);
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
	struct path_event_space *space;
	__u64 start_ns = 0;

	key.session = session;
	key.listener_tgid = listener_tgid;
	if (listener)
		start_ns = listener->group_leader->start_boottime;
	if (reported_before(&connect_out_seen, &key, start_ns))
		return;

	ev = reserve_path_event(LAC_EVENT_CONNECT_OUT, sizeof(*ev), &space);
	if (!ev)
		return;
	/*
	 * The path after the event is the listener's program: it is the
	 * listener that lacd describes in an actor record.
	 */
	fill_actor_task(&ev->actor);
	__builtin_memset(&ev->listener, 0, sizeof(ev->listener));
	ev->listener.tgid = listener_tgid;
	ev->listener.exe_path_len = -ENOENT;
	if (listener)
		describe_task(&ev->listener, listener, (char *)(ev + 1));
	ev->session = session;
	ev->listener_session = listener_session;
	ev->socket_type = socket_type;
	ev->pad = 0;
	if (submit_path_event(ev, sizeof(*ev), ev->listener.exe_path_len, space))
		mark_reported(&connect_out_seen, &key, &start_ns);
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

/* What a sample can hold of the user space that was running. */
#define USER_SAMPLES (PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER | \
		      PERF_SAMPLE_ADDR | PERF_SAMPLE_PHYS_ADDR |   \
		      PERF_SAMPLE_BRANCH_STACK)

/*
 * The flag bits of perf_event_attr follow read_format in one 64-bit word;
 * this one is part of the kernel's ABI.
 */
#define PERF_ATTR_EXCLUDE_USER (1ULL << 4)

static __always_inline __u32 perf_flags(struct perf_event *event)
{
	struct pmu *pmu = event->pmu;
	__u64 attr_flags = 0;
	__u32 flags = 0;

	bpf_probe_read_kernel(&attr_flags, sizeof(attr_flags), &event->attr.read_format + 1);
	if (attr_flags & PERF_ATTR_EXCLUDE_USER)
		flags |= LAC_PERF_EXCLUDE_USER;
	/* A kind of event that has an AUX buffer traces in hardware. */
	if (pmu && pmu->setup_aux)
		flags |= LAC_PERF_AUX;
	return flags;
}

/*
 * Whether an event that is not aimed at one process can see into the user
 * space of whatever runs on its CPU: by sampling user registers, the user
 * stack, data addresses or branches, by tracing in hardware, or as a
 * hardware breakpoint. An event that only counts sees numbers, not the
 * game's data.
 */
static __always_inline bool sees_user_space(struct perf_event *event, __u32 flags)
{
	if (flags & LAC_PERF_EXCLUDE_USER)
		return false;
	if (flags & LAC_PERF_AUX)
		return true;
	if (event->attr.type == PERF_TYPE_BREAKPOINT)
		return true;
	return event->attr.sample_period && (event->attr.sample_type & USER_SAMPLES);
}

/*
 * A performance-monitoring event aimed at a game: sampling it, counting in
 * it, or a hardware breakpoint on its memory. A process with CAP_PERFMON
 * gets these without the access check that lac_ptrace_access_check sees.
 *
 * User-space probes are reported whatever they are aimed at, because a probe
 * is placed on a file and then fires in every process that runs it.
 *
 * So are events opened on a whole CPU rather than on a process, if they can
 * see into user space: such an event observes every process that runs on
 * that CPU, the game included, and may have been opened before the game
 * started. A profiler opens one on each CPU, so these are reported once per
 * process and kind.
 */
SEC("lsm/perf_event_alloc")
int BPF_PROG(lac_perf_event_alloc, struct perf_event *event, int ret)
{
	struct task_struct *target = event->hw.target;
	__u32 type = event->attr.type;
	struct path_event_space *space;
	struct perf_key seen_key = {};
	struct lac_perf_event *ev;
	struct lac_config *cfg;
	__u64 target_session = 0;
	__u32 target_tgid = 0;
	__u64 start_ns = 0;
	bool once = false;
	__u32 flags;
	__u32 key = 0;

	if (is_lacd(bpf_get_current_pid_tgid() >> 32)) {
		count(LAC_COUNTER_PERF_EVENT_ALLOC);
		return ret;
	}
	flags = perf_flags(event);
	if (target) {
		target_session = session_of(target);
		if (target_session)
			target_tgid = target->tgid;
	}
	cfg = bpf_map_lookup_elem(&lac_config, &key);
	if (!target_session && !(cfg && cfg->uprobe_type && cfg->uprobe_type == type)) {
		if (target || !sees_user_space(event, flags))
			return ret;
		once = true;
		seen_key.config = event->attr.config;
		seen_key.type = type;
		seen_key.tgid = bpf_get_current_pid_tgid() >> 32;
		start_ns = bpf_get_current_task_btf()->group_leader->start_boottime;
		if (reported_before(&perf_seen, &seen_key, start_ns))
			return ret;
	}

	ev = reserve_path_event(LAC_EVENT_PERF, sizeof(*ev), &space);
	if (!ev)
		return ret;
	fill_actor(&ev->actor, (char *)(ev + 1));
	ev->target_session = target_session;
	ev->actor_session = session_of(bpf_get_current_task_btf());
	ev->config = event->attr.config;
	ev->target_tgid = target_tgid;
	ev->type = type;
	ev->bp_type = type == PERF_TYPE_BREAKPOINT ? event->attr.bp_type : 0;
	ev->cpu = event->cpu;
	ev->sample_type = event->attr.sample_type;
	ev->flags = flags;
	ev->pad = 0;
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space) && once)
		mark_reported(&perf_seen, &seen_key, &start_ns);
	return ret;
}

/*
 * A user-space probe being placed. The kernel has no security hook for
 * this, but every way of placing one ends up here: a probe defined in
 * tracefs when it is enabled, a perf event of the uprobe kind, and an eBPF
 * uprobe_multi link, which registers each of its offsets. It runs in the
 * context of the process that places the probe.
 *
 * A probe is placed on a file and fires in every process that runs that
 * code, where an eBPF program attached to it can read the process's memory.
 * So every probe is reported; lacd says which session maps the file. A
 * kernel without uprobes has no such function, and lacd then leaves this
 * program out.
 */
SEC("fentry/uprobe_register")
int BPF_PROG(lac_uprobe_register, struct inode *inode, loff_t offset,
	     loff_t ref_ctr_offset, struct uprobe_consumer *uc)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct lac_uprobe_event *ev;
	struct uprobe_key key = {};
	__u64 start_ns;

	key.ino = inode->i_ino;
	key.dev = inode->i_sb->s_dev;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	start_ns = task->group_leader->start_boottime;
	if (reported_before(&uprobes_seen, &key, start_ns))
		return 0;

	/* No path follows: only an LSM program could read it. */
	ev = reserve_event(LAC_EVENT_UPROBE, sizeof(*ev));
	if (!ev)
		return 0;
	fill_actor_without_path(&ev->actor);
	ev->actor_session = session_of(task);
	ev->ino = key.ino;
	ev->offset = offset;
	ev->dev = key.dev;
	ev->pad = 0;
	bpf_ringbuf_submit(ev, 0);
	mark_reported(&uprobes_seen, &key, &start_ns);
	return 0;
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
	struct module_file *remembered;
	struct inode *inode;
	bool is_module;

	is_module = id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE);
	if (bpf_core_enum_value_exists(enum kernel_read_file_id, READING_MODULE_COMPRESSED) &&
	    id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE_COMPRESSED))
		is_module = true;
	if (!is_module)
		return ret;

	remembered = bpf_task_storage_get(&module_files, bpf_get_current_task_btf(), 0,
					  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!remembered)
		return ret;
	inode = file->f_inode;
	remembered->ino = inode->i_ino;
	remembered->size = inode->i_size;
	/*
	 * The change time lets lacd tell whether the file it hashes later is
	 * still what the kernel read. The top bits of the nanoseconds are
	 * flags.
	 */
	remembered->ctime_sec = inode->i_ctime_sec;
	remembered->ctime_nsec = inode->i_ctime_nsec & 0x3fffffff;
	remembered->path_len = bpf_d_path(&file->f_path, remembered->path,
					  sizeof(remembered->path));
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
	if (id == bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		bpf_task_storage_delete(&module_files, bpf_get_current_task_btf());
	return ret;
}

static __always_inline void confirm_bpf_access(__u32 cmd);

/*
 * Notes the program of a thread that the kernel lets load or remove a
 * module: init_module, finit_module and delete_module all ask first.
 *
 * Also reports a link of lac's that a process other than lacd asked for by
 * its id, once the kernel lets it have one: it asks for CAP_SYS_ADMIN
 * first, in the first user namespace, with the caller's own credentials. A
 * program on this hook only runs if the capability module, which always
 * comes first, granted the capability. Only that check counts: a process
 * has every capability in a user namespace of its own, which gets it no
 * link.
 */
SEC("lsm/capable")
int BPF_PROG(lac_capable, const struct cred *cred, struct user_namespace *ns,
	     int cap, unsigned int opts, int ret)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct module_actor *noted;
	struct file *exe;

	/* Only the first user namespace has no parent, at level 0. */
	if (cap == CAP_SYS_ADMIN && ns->level == 0 && cred == task->cred)
		confirm_bpf_access(BPF_LINK_GET_FD_BY_ID);
	if (cap != CAP_SYS_MODULE)
		return ret;
	noted = bpf_task_storage_get(&module_actors, task, 0,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!noted)
		return ret;
	noted->path_len = -ENOENT;
	__builtin_memset(&noted->exe, 0, sizeof(noted->exe));
	exe = bpf_get_task_exe_file(task);
	if (!exe)
		return ret;
	fill_file_id(&noted->exe, exe->f_inode);
	noted->path_len = bpf_path_d_path(&exe->f_path, noted->path, sizeof(noted->path));
	bpf_put_file(exe);
	return ret;
}

/* fill_actor for the module tracepoints, from what lac_capable noted. */
static __always_inline void fill_module_actor(struct lac_actor *actor, char *path)
{
	struct module_actor *noted;

	fill_actor_task(actor);
	noted = bpf_task_storage_get(&module_actors, bpf_get_current_task_btf(), 0, 0);
	if (!noted)
		return;
	actor->exe = noted->exe;
	actor->exe_path_len = noted->path_len;
	bpf_probe_read_kernel(path, LAC_PATH_LEN, noted->path);
}

/* A module passed the kernel's checks and is about to be initialised. */
SEC("tp_btf/module_load")
int BPF_PROG(lac_module_load, struct module *mod)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct path_event_space *space;
	struct lac_module_event *ev;
	struct module_file *file;

	ev = reserve_path_event(LAC_EVENT_MODULE, sizeof(*ev), &space);
	if (!ev)
		return 0;
	fill_module_actor(&ev->actor, (char *)(ev + 1));
	ev->taints = mod->taints;
	ev->file_ino = 0;
	ev->file_size = 0;
	ev->file_ctime_sec = 0;
	ev->flags = 0;
	ev->path_len = 0;
	ev->file_ctime_nsec = 0;
	ev->pad = 0;
	__builtin_memcpy(ev->name, mod->name, sizeof(ev->name));
	ev->path[0] = 0;

	file = bpf_task_storage_get(&module_files, task, 0, 0);
	if (file) {
		ev->flags |= LAC_MODULE_FROM_FILE;
		ev->file_ino = file->ino;
		ev->file_size = file->size;
		ev->file_ctime_sec = file->ctime_sec;
		ev->file_ctime_nsec = file->ctime_nsec;
		ev->path_len = file->path_len;
		bpf_probe_read_kernel(ev->path, sizeof(ev->path), file->path);
		bpf_task_storage_delete(&module_files, task);
	}
	submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space);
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
	struct path_event_space *space;

	ev = reserve_path_event(LAC_EVENT_MODULE_FREE, sizeof(*ev), &space);
	if (!ev)
		return 0;
	fill_module_actor(&ev->actor, (char *)(ev + 1));
	__builtin_memcpy(ev->name, mod->name, sizeof(ev->name));
	submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space);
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
	struct path_event_space *space;
	struct lac_bpf_prog_event *ev;

	if (is_lacd(bpf_get_current_pid_tgid() >> 32)) {
		count(LAC_COUNTER_BPF_PROG_LOAD);
		return 0;
	}

	ev = reserve_path_event(LAC_EVENT_BPF_PROG, sizeof(*ev), &space);
	if (!ev)
		return 0;
	fill_actor(&ev->actor, (char *)(ev + 1));
	ev->prog_type = attr->prog_type;
	ev->attach_type = attr->expected_attach_type;
	__builtin_memcpy(ev->name, attr->prog_name, sizeof(ev->name));
	submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space);
	return 0;
}

/*
 * Reserves a bpf_access event for the calling process and fills in all but
 * its actor, or returns NULL: for lacd itself, for an object that is not
 * lac's, and for what was reported for this process already. `key` gets the
 * caller's tgid, `start_ns` its start time, for mark_reported.
 */
static __always_inline struct lac_bpf_access_event *
reserve_bpf_access(struct bpf_access_key *key, __u64 *start_ns,
		   struct path_event_space **space)
{
	struct lac_own_object own = { .kind = key->object, .id = key->id };
	struct lac_bpf_access_event *ev;

	if (!bpf_map_lookup_elem(&own_objects, &own))
		return NULL;
	key->tgid = bpf_get_current_pid_tgid() >> 32;
	if (is_lacd(key->tgid))
		return NULL;
	*start_ns = bpf_get_current_task_btf()->group_leader->start_boottime;
	if (reported_before(&bpf_access_seen, key, *start_ns))
		return NULL;

	ev = reserve_path_event(LAC_EVENT_BPF_ACCESS, sizeof(*ev), space);
	if (!ev)
		return NULL;
	ev->object = key->object;
	ev->id = key->id;
	ev->access = key->access;
	ev->writable = key->writable;
	return ev;
}

/*
 * Reports the calling process for an access to one of lac's own objects,
 * once per process, object, access and writability. Only for LSM programs,
 * and only for what the kernel has let the process do.
 */
static __always_inline void bpf_access_event(__u32 object, __u32 id, __u32 access,
					     __u32 writable)
{
	struct bpf_access_key key = {
		.object = object, .id = id, .access = access, .writable = writable,
	};
	struct path_event_space *space;
	struct lac_bpf_access_event *ev;
	__u64 start_ns;

	ev = reserve_bpf_access(&key, &start_ns, &space);
	if (!ev)
		return;
	fill_actor(&ev->actor, (char *)(ev + 1));
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space))
		mark_reported(&bpf_access_seen, &key, &start_ns);
}

/*
 * A descriptor being made for a map: asked for by the map's id, taken from
 * where the map was pinned, or for a map just created. The kernel has
 * checked by now that the process may have it. Every way of reading or
 * changing a map from user space starts with one.
 */
SEC("lsm/bpf_map")
int BPF_PROG(lac_bpf_map, struct bpf_map *map, fmode_t fmode, int ret)
{
	bpf_access_event(LAC_BPF_MAP, map->id, LAC_BPF_OPEN, (fmode & FMODE_WRITE) != 0);
	return ret;
}

/* The same for a program: asked for by its id, or taken from where it was pinned. */
SEC("lsm/bpf_prog")
int BPF_PROG(lac_bpf_prog, struct bpf_prog *prog, int ret)
{
	bpf_access_event(LAC_BPF_PROG, prog->aux->id, LAC_BPF_OPEN, 0);
	return ret;
}

/*
 * The names the kernel gives the files of descriptors for eBPF objects. A
 * link has two: one for the descriptor made with the link, one for those
 * made for it later. Compared over BPF_FILE_NAME_LEN bytes, the map's with
 * the zero that ends it.
 */
#define BPF_FILE_NAME_LEN 8
#define BPF_MAP_FILE_NAME  "bpf-map"
#define BPF_PROG_FILE_NAME "bpf-prog"
#define BPF_LINK_FILE_NAME "bpf-link"
#define BPF_NEW_LINK_FILE_NAME "bpf_link"

static __always_inline bool file_name_is(const char *name, const char *want)
{
	int i;

	for (i = 0; i < BPF_FILE_NAME_LEN; i++)
		if (name[i] != want[i])
			return false;
	return true;
}

/*
 * Which eBPF object `file` is a descriptor for: its kind and id go to
 * `object`, and false if it is none. Such a descriptor is an anonymous file
 * of one of the names above, which, as for a perf event, only the kernel can
 * make.
 */
static __always_inline bool object_of_file(struct file *file, struct lac_own_object *object)
{
	char name[BPF_FILE_NAME_LEN] = {};
	struct dentry *dentry;
	void *private;
	__u32 len;

	if (BPF_CORE_READ(file, f_inode, i_sb, s_magic) != ANON_INODE_FS_MAGIC)
		return false;
	dentry = BPF_CORE_READ(file, f_path.dentry);
	if (!dentry)
		return false;
	len = BPF_CORE_READ(dentry, d_name.len);
	if (len != BPF_FILE_NAME_LEN - 1 && len != BPF_FILE_NAME_LEN)
		return false;
	/* Names end in a zero, so the map's 7 bytes can be read as 8. */
	if (bpf_probe_read_kernel(name, BPF_FILE_NAME_LEN, BPF_CORE_READ(dentry, d_name.name)))
		return false;

	private = BPF_CORE_READ(file, private_data);
	if (file_name_is(name, BPF_MAP_FILE_NAME)) {
		object->kind = LAC_BPF_MAP;
		object->id = BPF_CORE_READ((struct bpf_map *)private, id);
	} else if (file_name_is(name, BPF_PROG_FILE_NAME)) {
		object->kind = LAC_BPF_PROG;
		object->id = BPF_CORE_READ((struct bpf_prog *)private, aux, id);
	} else if (file_name_is(name, BPF_LINK_FILE_NAME) ||
		   file_name_is(name, BPF_NEW_LINK_FILE_NAME)) {
		object->kind = LAC_BPF_LINK;
		object->id = BPF_CORE_READ((struct bpf_link *)private, id);
	} else {
		return false;
	}
	return true;
}

/*
 * The file of the calling process's descriptor `fd`, or NULL. It is looked
 * up here, before the kernel looks it up itself; see docs/known-limits.md.
 */
static __always_inline struct file *file_of_fd(__u32 fd)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct file *file = NULL;
	struct fdtable *fdt;
	struct file **fds;

	fdt = BPF_CORE_READ(task, files, fdt);
	if (!fdt || fd >= BPF_CORE_READ(fdt, max_fds))
		return NULL;
	fds = BPF_CORE_READ(fdt, fd);
	if (bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]))
		return NULL;
	return file;
}

/* From include/uapi/linux/magic.h. */
#define BPF_FS_MAGIC    0xcafe4a11

/*
 * Whether the kernel lets the calling process read (`mode` FMODE_READ),
 * change (FMODE_WRITE), or both, the map that `file` is a descriptor for, as
 * map_get_sys_perms in kernel/bpf/syscall.c decides: by how the descriptor
 * was opened, and never change a frozen map.
 *
 * The kernel looks at FMODE_CAN_READ and FMODE_CAN_WRITE, bits whose values
 * are not in the kernel's BTF and have moved before. A descriptor for a map
 * has them exactly when it has FMODE_READ and FMODE_WRITE, since a map's
 * file has read and write methods (bpf_dummy_read, bpf_dummy_write), so
 * those are looked at instead.
 */
static __always_inline bool map_allows(struct file *file, __u32 mode)
{
	__u32 allowed = BPF_CORE_READ(file, f_mode);
	struct bpf_map *map = BPF_CORE_READ(file, private_data);

	if (BPF_CORE_READ(map, frozen))
		allowed &= ~FMODE_WRITE;
	return (allowed & mode) == mode;
}

/* From arch/x86/include/asm/thread_info.h and arch/arm64/include/uapi/asm/ptrace.h. */
#define TS_COMPAT 0x0002
#define PSR_MODE32_BIT 0x10

/*
 * Whether the calling thread is in a bpf() system call: by the call's
 * number in the table the thread called through. On x86 that is 321 for
 * 64-bit and x32 programs, which x32 marks with a bit of its own, and 357
 * for 32-bit ones, which the kernel marks with TS_COMPAT (in a 64-bit
 * program's table 357 is nothing, and in a 32-bit one 321 is signalfd). On
 * arm64 it is 280 for 64-bit programs and 386 for 32-bit ones, whose
 * registers say they run in 32-bit mode (280 is waitid there).
 */
static __always_inline bool in_bpf_call(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
	long nr;

#if defined(__TARGET_ARCH_x86)
	nr = BPF_CORE_READ(regs, orig_ax);
	if (task->thread_info.status & TS_COMPAT)
		return nr == 357;
	return nr == 321 || nr == (321 | 0x40000000);
#elif defined(__TARGET_ARCH_arm64)
	nr = BPF_CORE_READ(regs, syscallno);
	if (BPF_CORE_READ(regs, pstate) & PSR_MODE32_BIT)
		return nr == 386;
	return nr == 280;
#else
#error "no bpf() system call numbers for this architecture"
#endif
}

/*
 * An access that lac_bpf saw being asked for and that the kernel has yet to
 * check, made in the bpf() call `cmd`. Reported once the kernel lets it
 * through, from the hook that sees that: a refused attempt changes nothing,
 * and any user may make one.
 */
struct bpf_access_pending {
	__u32 cmd;
	__u32 object;
	__u32 id;
	__u32 access;
	__u32 writable;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct bpf_access_pending);
} bpf_access_pending SEC(".maps");

static __always_inline void note_bpf_access(__u32 cmd, struct lac_own_object *object,
					    __u32 access)
{
	struct bpf_access_pending *pending;

	if (!bpf_map_lookup_elem(&own_objects, object))
		return;
	pending = bpf_task_storage_get(&bpf_access_pending, bpf_get_current_task_btf(), 0,
				       BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!pending)
		return;
	pending->cmd = cmd;
	pending->object = object->kind;
	pending->id = object->id;
	pending->access = access;
	pending->writable = 0;
}

/*
 * The kernel let the calling thread past the check that comes last before
 * it carries out the bpf() call `cmd`: report what lac_bpf noted for it. A
 * note is only ever for the bpf() call under way: lac_bpf drops it at the
 * start of each, and lac_bpf_end at the end.
 */
static __always_inline void confirm_bpf_access(__u32 cmd)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct bpf_access_pending *pending;
	__u32 object, id, access;

	pending = bpf_task_storage_get(&bpf_access_pending, task, 0, 0);
	if (!pending || pending->cmd != cmd || !in_bpf_call())
		return;
	object = pending->object;
	id = pending->id;
	access = pending->access;
	bpf_task_storage_delete(&bpf_access_pending, task);
	bpf_access_event(object, id, access, 0);
}

/*
 * A file being made in a directory: for a BPF filesystem, an object being
 * pinned there, after the kernel has checked that the process may write to
 * the directory.
 */
SEC("lsm/inode_create")
int BPF_PROG(lac_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode,
	     int ret)
{
	if (dir->i_sb->s_magic == BPF_FS_MAGIC)
		confirm_bpf_access(BPF_OBJ_PIN);
	return ret;
}

/*
 * Every bpf() call, before the kernel acts on it. This sees a link being
 * asked for by its id, which no other hook does, and an object being used
 * through a descriptor, including one the process did not ask for itself
 * but was handed or inherited: a map's entries being read or changed, an
 * object being pinned in a BPF filesystem, the kernel being asked about it,
 * or a map being bound to a program.
 *
 * The kernel has not checked anything yet. What only a check in the
 * kernel's own code decides, whether the process may have a link and
 * whether it may pin an object there, is noted here and reported from the
 * hook that runs once the check has passed (lac_capable, lac_inode_create).
 * Whether it may read or change a map depends on the descriptor alone,
 * which is looked at here as the kernel would.
 *
 * Returns 0 instead of the verdict, as lac_bpf_prog_load does, and for the
 * same reason.
 */
SEC("lsm/bpf")
int BPF_PROG(lac_bpf, int cmd, union bpf_attr *attr)
{
	struct lac_own_object object, prog;
	__u32 access, fd, mode;
	struct file *file;

	/* lacd uses its maps all the time; no need to look at the descriptor. */
	if (is_lacd(bpf_get_current_pid_tgid() >> 32))
		return 0;
	/* A note is for one bpf() call only. */
	bpf_task_storage_delete(&bpf_access_pending, bpf_get_current_task_btf());

	switch (cmd) {
	case BPF_LINK_GET_FD_BY_ID:
		/* Allowed only with CAP_SYS_ADMIN; see lac_capable. */
		object.kind = LAC_BPF_LINK;
		object.id = attr->link_id;
		note_bpf_access(cmd, &object, LAC_BPF_OPEN);
		return 0;
	case BPF_OBJ_PIN:
		file = file_of_fd(attr->bpf_fd);
		if (file && object_of_file(file, &object))
			note_bpf_access(cmd, &object, LAC_BPF_PIN);
		return 0;
	case BPF_OBJ_GET_INFO_BY_FD:
		/* Any descriptor for the object will do. */
		file = file_of_fd(attr->info.bpf_fd);
		if (file && object_of_file(file, &object))
			bpf_access_event(object.kind, object.id, LAC_BPF_INFO, 0);
		return 0;
	case BPF_PROG_BIND_MAP:
		if (attr->prog_bind_map.flags)
			return 0;
		file = file_of_fd(attr->prog_bind_map.prog_fd);
		if (!file || !object_of_file(file, &prog) || prog.kind != LAC_BPF_PROG)
			return 0;
		file = file_of_fd(attr->prog_bind_map.map_fd);
		if (file && object_of_file(file, &object) && object.kind == LAC_BPF_MAP)
			bpf_access_event(LAC_BPF_MAP, object.id, LAC_BPF_BIND, 0);
		return 0;
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_GET_NEXT_KEY:
		access = LAC_BPF_READ;
		mode = FMODE_READ;
		fd = attr->map_fd;
		break;
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_FREEZE:
		access = LAC_BPF_WRITE;
		mode = FMODE_WRITE;
		fd = attr->map_fd;
		break;
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
		access = LAC_BPF_WRITE;
		mode = FMODE_READ | FMODE_WRITE;
		fd = attr->map_fd;
		break;
	case BPF_MAP_LOOKUP_BATCH:
		access = LAC_BPF_READ;
		mode = FMODE_READ;
		fd = attr->batch.map_fd;
		break;
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
		access = LAC_BPF_WRITE;
		mode = FMODE_WRITE;
		fd = attr->batch.map_fd;
		break;
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
		access = LAC_BPF_WRITE;
		mode = FMODE_READ | FMODE_WRITE;
		fd = attr->batch.map_fd;
		break;
	default:
		return 0;
	}
	file = file_of_fd(fd);
	if (file && object_of_file(file, &object) && object.kind == LAC_BPF_MAP &&
	    map_allows(file, mode))
		bpf_access_event(LAC_BPF_MAP, object.id, access, 0);
	return 0;
}

/*
 * A bpf() call has ended. What lac_bpf noted for it was refused, since the
 * hook that reports it did not run, and must not be taken for something the
 * thread does after the call, such as work the kernel does for it on the
 * way back to user space while the call's number is still in its
 * registers. On the system call itself, so that a call the kernel refused
 * early ends here too: one program for each table bpf() is in.
 */
static __always_inline void end_bpf_call(void)
{
	bpf_task_storage_delete(&bpf_access_pending, bpf_get_current_task_btf());
}

#if defined(__TARGET_ARCH_x86)
/* For 64-bit and x32 programs. */
SEC("fexit/__x64_sys_bpf")
int BPF_PROG(lac_bpf_end, const struct pt_regs *regs, long ret)
{
	end_bpf_call();
	return 0;
}

/* For 32-bit programs, which a kernel can be built without. */
SEC("fexit/__ia32_sys_bpf")
int BPF_PROG(lac_bpf_end_32, const struct pt_regs *regs, long ret)
{
	end_bpf_call();
	return 0;
}
#elif defined(__TARGET_ARCH_arm64)
/* For 64-bit and 32-bit programs alike. */
SEC("fexit/__arm64_sys_bpf")
int BPF_PROG(lac_bpf_end, const struct pt_regs *regs, long ret)
{
	end_bpf_call();
	return 0;
}
#endif

/*
 * The calling thread's program, noted by lac_mmap_file when the thread maps
 * one of lac's maps, for lac_bpf_map_mmap, which cannot ask for it itself.
 */
struct map_mmap_actor {
	__u32 id;
	__u32 pad;
	struct module_actor actor;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct map_mmap_actor);
} map_mmap_actors SEC(".maps");

/* For lac_mmap_file: `file` being mapped, if it is a descriptor for one of lac's maps. */
static __always_inline void note_map_mmap(struct file *file, unsigned long prot)
{
	struct bpf_access_key key = { .object = LAC_BPF_MAP, .access = LAC_BPF_MMAP };
	struct lac_own_object object;
	struct map_mmap_actor *noted;
	struct task_struct *task;
	struct file *exe;

	if (!object_of_file(file, &object) || object.kind != LAC_BPF_MAP ||
	    !bpf_map_lookup_elem(&own_objects, &object))
		return;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	if (is_lacd(key.tgid))
		return;
	key.id = object.id;
	key.writable = (prot & PROT_WRITE) != 0;
	task = bpf_get_current_task_btf();
	if (reported_before(&bpf_access_seen, &key, task->group_leader->start_boottime))
		return;

	noted = bpf_task_storage_get(&map_mmap_actors, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!noted)
		return;
	noted->id = object.id;
	noted->actor.path_len = -ENOENT;
	__builtin_memset(&noted->actor.exe, 0, sizeof(noted->actor.exe));
	exe = bpf_get_task_exe_file(task);
	if (!exe)
		return;
	fill_file_id(&noted->actor.exe, exe->f_inode);
	noted->actor.path_len = bpf_path_d_path(&exe->f_path, noted->actor.path,
						sizeof(noted->actor.path));
	bpf_put_file(exe);
}

/*
 * One of lac's maps being mapped into a process's memory, once the kernel
 * has let it: a ring buffer's position, or an array's entries, that the
 * process can then read, or change if `writable`. Only maps made to be
 * mapped can be; of lac's, that is the ring buffer `events`.
 */
SEC("fexit/bpf_map_mmap")
int BPF_PROG(lac_bpf_map_mmap, struct file *file, struct vm_area_struct *vma, int ret)
{
	struct bpf_access_key key = { .object = LAC_BPF_MAP, .access = LAC_BPF_MMAP };
	struct task_struct *task = bpf_get_current_task_btf();
	struct path_event_space *space;
	struct lac_bpf_access_event *ev;
	struct map_mmap_actor *noted;
	struct bpf_map *map;
	__u64 start_ns;

	/* Noted for this call only; it must not be taken for a later one. */
	noted = bpf_task_storage_get(&map_mmap_actors, task, 0, 0);
	if (ret)
		goto out;
	map = BPF_CORE_READ(file, private_data);
	key.id = BPF_CORE_READ(map, id);
	key.writable = (vma->vm_flags & VM_WRITE) != 0;
	ev = reserve_bpf_access(&key, &start_ns, &space);
	if (!ev)
		goto out;
	fill_noted_actor(&ev->actor, noted && noted->id == key.id ? &noted->actor : NULL,
			 (char *)(ev + 1));
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space))
		mark_reported(&bpf_access_seen, &key, &start_ns);
out:
	if (noted)
		bpf_task_storage_delete(&map_mmap_actors, task);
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
 * The kernel asks security_locked_down() before every operation that kernel
 * lockdown can forbid, whether or not lockdown is on. It is the kernel's own
 * list of ways to reach kernel or physical memory, which makes it one place
 * to see /dev/mem, /proc/kcore, MSR writes, raw port and PCI access, and
 * kexec. The rest of that list (debugfs, tracefs and so on) is ignored.
 *
 * lac_locked_down runs when the function returns, after every LSM has
 * answered, so it sees attempts that lockdown refuses as well as the ones it
 * allows. An lsm/locked_down program runs only if the LSMs before it in the
 * boot's order let the operation through, and lockdown usually comes first;
 * this one only notes the program of the process for lac_locked_down, which,
 * not being an LSM program, cannot read its path.
 */
SEC("lsm/locked_down")
int BPF_PROG(lac_note_locked_down, enum lockdown_reason what, int ret)
{
	struct kernel_access_key key = {};
	struct module_actor *noted;
	struct task_struct *task;
	struct file *exe;

	key.access = kernel_access_of(what);
	if (!key.access)
		return ret;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	if (is_lacd(key.tgid))
		return ret;
	/* Most likely to be allowed, then; no need if that was reported. */
	task = bpf_get_current_task_btf();
	if (reported_before(&kernel_access_seen, &key, task->group_leader->start_boottime))
		return ret;

	noted = bpf_task_storage_get(&kernel_access_actors, task, 0,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!noted)
		return ret;
	noted->path_len = -ENOENT;
	__builtin_memset(&noted->exe, 0, sizeof(noted->exe));
	exe = bpf_get_task_exe_file(task);
	if (!exe)
		return ret;
	fill_file_id(&noted->exe, exe->f_inode);
	noted->path_len = bpf_path_d_path(&exe->f_path, noted->path, sizeof(noted->path));
	bpf_put_file(exe);
	return ret;
}

SEC("fexit/security_locked_down")
int BPF_PROG(lac_locked_down, enum lockdown_reason what, int ret)
{
	struct lac_kernel_access_event *ev;
	struct kernel_access_key key = {};
	struct path_event_space *space;
	struct module_actor *noted;
	struct task_struct *task;
	__u64 start_ns;

	key.access = kernel_access_of(what);
	if (!key.access)
		return 0;
	key.tgid = bpf_get_current_pid_tgid() >> 32;
	if (is_lacd(key.tgid))
		return 0;
	key.refused = ret != 0;

	task = bpf_get_current_task_btf();
	/* Noted for this call only; it must not be taken for a later one. */
	noted = bpf_task_storage_get(&kernel_access_actors, task, 0, 0);
	start_ns = task->group_leader->start_boottime;
	if (reported_before(&kernel_access_seen, &key, start_ns))
		goto out;

	ev = reserve_path_event(LAC_EVENT_KERNEL_ACCESS, sizeof(*ev), &space);
	if (!ev)
		goto out;
	fill_noted_actor(&ev->actor, noted, (char *)(ev + 1));
	ev->access = key.access;
	ev->refused = key.refused;
	if (submit_path_event(ev, sizeof(*ev), ev->actor.exe_path_len, space))
		mark_reported(&kernel_access_seen, &key, &start_ns);
out:
	if (noted)
		bpf_task_storage_delete(&kernel_access_actors, task);
	return 0;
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
		if (is_memory_backed(sb))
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

/*
 * Writes one lac_module_record for each loaded module that has symbols, which
 * every module has. The kernel's symbol table goes through the same list of
 * modules /proc/modules does, but by other code, so lacd compares the two.
 */
SEC("iter/ksym")
int lac_dump_modules(struct bpf_iter__ksym *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	__u64 reading = ctx->meta->session_id;
	struct kallsym_iter *iter = ctx->ksym;
	struct lac_module_record record = {};
	struct lac_module_record *last;
	bool same = true;
	int i;

	if (ctx->meta->seq_num == 0)
		bpf_map_update_elem(&module_readings, &reading, &record, BPF_ANY);
	if (!iter)
		return 0;
	/*
	 * The kernel's own symbols have no module name. After the modules'
	 * come those of eBPF programs, ftrace and kprobes, under names such as
	 * "bpf" that are not modules; past the modules, which is also where
	 * the iterator's last call is, the reading has no use for its entry.
	 */
	if (iter->pos_mod_end && iter->pos >= iter->pos_mod_end) {
		bpf_map_delete_elem(&module_readings, &reading);
		return 0;
	}
	__builtin_memcpy(record.name, iter->module_name, sizeof(record.name));
	if (!record.name[0])
		return 0;

	/*
	 * If the entry was pushed out of the map, this module may be written
	 * twice, which lacd does not mind, but none is left out.
	 */
	last = bpf_map_lookup_elem(&module_readings, &reading);
	if (!last) {
		bpf_map_update_elem(&module_readings, &reading, &record, BPF_ANY);
		bpf_seq_write(seq, &record, sizeof(record));
		return 0;
	}

	/* A module's symbols come one after the other. */
	for (i = 0; i < LAC_MODULE_NAME_LEN; i++) {
		if (record.name[i] != last->name[i]) {
			same = false;
			break;
		}
		if (!record.name[i])
			break;
	}
	if (same)
		return 0;
	/*
	 * A whole new value rather than a change to this one, which the map
	 * could have handed to another reading meanwhile if it had to push
	 * this one out.
	 */
	bpf_map_update_elem(&module_readings, &reading, &record, BPF_ANY);
	bpf_seq_write(seq, &record, sizeof(record));
	return 0;
}

#define PERF_FILE_NAME "[perf_event]"

/*
 * Writes one lac_open_perf_record for each performance event that is open
 * on a whole CPU and can see into user space, which lacd lists when a game
 * registers: an event opened before the game started observes it all the
 * same. Each open file is visited once, whichever threads share it.
 */
SEC("iter/task_file")
int lac_dump_perf_events(struct bpf_iter__task_file *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	struct lac_open_perf_record record = {};
	char name[sizeof(PERF_FILE_NAME)] = {};
	struct task_struct *leader;
	struct perf_event *event;
	struct dentry *dentry;
	struct mm_struct *mm;
	struct file *exe;
	int i;

	if (!task || !file)
		return 0;
	/*
	 * A perf event is an anonymous file of that name. Anyone can give a
	 * file of their own that name and hold it open, so the name counts
	 * only on the filesystem of anonymous files, whose names the kernel
	 * chooses; otherwise something else would be read as a perf event.
	 */
	if (file->f_inode->i_sb->s_magic != ANON_INODE_FS_MAGIC)
		return 0;
	dentry = file->f_path.dentry;
	if (!dentry || dentry->d_name.len != sizeof(PERF_FILE_NAME) - 1)
		return 0;
	if (bpf_probe_read_kernel(name, sizeof(PERF_FILE_NAME) - 1, dentry->d_name.name))
		return 0;
	for (i = 0; i < sizeof(PERF_FILE_NAME) - 1; i++)
		if (name[i] != PERF_FILE_NAME[i])
			return 0;
	if (is_lacd(task->tgid))
		return 0;

	event = bpf_core_cast(file->private_data, struct perf_event);
	if (event->hw.target)
		return 0;
	record.flags = perf_flags(event);
	if (!sees_user_space(event, record.flags))
		return 0;
	record.config = event->attr.config;
	record.sample_type = event->attr.sample_type;
	record.type = event->attr.type;
	record.bp_type = record.type == PERF_TYPE_BREAKPOINT ? event->attr.bp_type : 0;
	record.cpu = event->cpu;

	leader = task->group_leader;
	record.holder.start_ns = leader->start_boottime;
	/*
	 * Which file its program is, without the path, which only an LSM
	 * program can read: the holder is alive, and lacd finds it in /proc.
	 */
	record.holder.exe_path_len = -ENOENT;
	mm = task->mm;
	exe = mm ? mm->exe_file : NULL;
	if (exe) {
		fill_file_id(&record.holder.exe, exe->f_inode);
		record.holder.exe_path_len = -EOPNOTSUPP;
	}
	record.holder.tgid = task->tgid;
	record.holder.pid = task->pid;
	record.holder.ppid = task->real_parent->tgid;
	record.holder.uid = BPF_CORE_READ(task, real_cred, uid.val);
	bpf_probe_read_kernel_str(record.holder.comm, sizeof(record.holder.comm), leader->comm);
	bpf_seq_write(seq, &record, sizeof(record));
	return 0;
}
