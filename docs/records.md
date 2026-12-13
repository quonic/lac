# Records

lacd prints one JSON object per line, to the journal when it runs as a
service. A game's [reports](verifying.md#reports) carry the same records.
Each starts with the version of the record format and its `type`
([below](#the-format-and-its-version)); the tables name the notable fields,
and [schema/record.schema.json](schema/record.schema.json) lists them all.

| `type` | When | Notable fields |
|---|---|---|
| `platform` | At startup | See [the platform record](#the-platform-record) |
| `key` | At startup | `alg` (`ed25519`), `key`: the key this run of lacd signs reports with, `in_tpm`: whether the TPM holds it, which it does not (`false`): it is in lacd's memory, and [attestations](verifying.md#the-checkpoint) vouch for the records instead |
| `existing_bpf_prog` | At startup, once for each eBPF program already loaded | `id`, `prog_type`, `name`, `uid`, `loaded_boot_ns` |
| `existing_bpf_progs` | At startup, after those | `listed`, `count` |
| `existing_module` | At startup, once for each module already loaded | `name`, `taint`, `build_id`, `path`, `sha256`, `build_id_matches`; see [modules loaded before lacd](#modules-loaded-before-lacd) |
| `existing_modules` | At startup, after those | `listed`, `count` |
| `existing_perf` | A game registered, once for each kind of performance event already open on a whole CPU that can see into user space, per process | `session`, `pmu`, `cpu`, `sample_type`, `actor_*` |
| `existing_perf_events` | After those | `session`, `listed`, `count` |
| `ready` | Hooks attached and socket open | `programs`, `socket` |
| `session` | lacd started, or a game registered | `session`, `tgid`, `uid`, `role` (`lacd` or `game`) |
| `event` | The kernel side saw something | `seq`, `kind`, and the fields of that kind |
| `actor` | A process first did something from the list below | `exe`, `sha256`, `ancestors` |
| `mapping` | A file is newly mapped as executable in a game process | `path`, `sha256`, `deleted`, `memory_backed`, `unmapped` |
| `anon_exec` | A game process's executable memory without a file changed | `regions`, `bytes`, `writable_regions` |
| `module` | After a `module_load` event | `name`, `path`, `sha256` |
| `kernel_state` | The taint flags, the lockdown mode or the IOMMU groups changed | `tainted`, `lockdown`, `iommu` |
| `heartbeat` | At startup and at every interval | See [heartbeats](#heartbeats) |
| `mismatch` | Two lists of the same thing keep disagreeing | `check`, `problem`, and `tgid` or `name` |

Events come straight from the kernel side and carry a sequence number that is
assigned before the event is queued, so a gap in `seq` in the journal means
events were dropped. A game's report leaves out the events about other games,
so a gap there means nothing; the heartbeats' `dropped` counts the drops (see
[dropped events](verifying.md#dropped-events)). Their `kind` is one of:

| `kind` | Meaning | Notable fields |
|---|---|---|
| `access_check` | A process asked for access to a game process | `session`, `target_tgid`, `access` (`attach` or `read`), `actor_*` |
| `exec_map` | A game process is gaining executable memory, or making executable memory writable | `via` (`mmap` or `mprotect`), `anonymous`, `writable`, `suppressed` |
| `process` | A process joined the session, switched programs, or ended | `change` (`fork`, `exec` or `exit`), `tgid`, `parent_tgid` |
| `perf` | A performance event was opened on a game process, or on a whole CPU in a way that sees into user space, or a user-space probe was placed anywhere | `session`, `target_tgid`, `pmu`, `config`, `bp_type`, `cpu`, `sample_type`, `exclude_user`, `aux`, `actor_*` |
| `module_load` | A kernel module was loaded | `name`, `taints`, `from_file`, `path`, `actor_*` |
| `module_free` | A kernel module was removed | `name`, `actor_*` |
| `bpf_prog` | An eBPF program was loaded | `prog_type`, `attach_type`, `name`, `actor_*` |
| `kernel_access` | A process opened a way into kernel or physical memory, or tried to | `access`, `allowed`, `actor_*` |
| `bpf_access` | A process other than lacd got one of LAC's own eBPF maps, programs or links, or used one | `object`, `id`, `name`, `access`, `writable`, `actor_*` |
| `uprobe` | A user-space probe was placed on a file | `session`, `dev`, `ino`, `offset`, `path`, `actor_*` |
| `connect` | A process from outside a session connected to a unix socket that a process of the session listens on, or sent a datagram to a unix socket that a process of the session made | `session`, `listener_tgid`, `actor_session`, `socket_type`, `actor_*` |
| `connect_out` | A process of a session connected to a unix socket that a process outside the session listens on | `session`, `listener_tgid`, `listener_session`, `listener_comm`, `socket_type`, `actor_*` |
| `mapped_file_write` | A file that a process of the session mapped executable is being changed | `session`, `change`, `dev`, `ino`, `size`, `actor_session`, `actor_*` |
| `unknown` | The kernel side sent a kind this lacd has no name for, which only a kernel side and a lacd of different builds can do; printed so that `seq` stays complete | `kind_number` |

A value the kernel side gives that lacd has no name for is printed as
`other`: in `access` of a `kernel_access`, `object` and `access` of a
`bpf_access`, `prog_type`, `socket_type` and `pmu`. `change` of a `process`
or `mapped_file_write` is `unknown` instead.

In an `access_check`, `actor_session` is 0 unless the actor is itself part of
a registered game; when it equals `session`, the game is touching its own
processes. An `attach` is reported every time. A `read` is what every tool
that lists processes does to every process, again and again, so it is
reported once for each pair of processes.

A `connect` is reported once for each connecting process, session and
`socket_type` (`stream`, `seqpacket` or `dgram`). There is nothing wrong with
a connection as such. It is reported because it is how one process gets
another to act for it: any program that joins a game's Wine session can ask
Wine's server to read and write the game's memory, and what LAC then sees is
the server, which belongs to the game, doing so.

A listening socket counts as the session's if the process that made it
listen is in the session when the connection is made, so also when a game
started listening before it registered. A datagram socket counts as the
session's if a process of the session made it; sending to it, or connecting
a datagram socket to it, is a `connect` with `socket_type` `dgram`, and
`listener_tgid` is the process that made it.

A `connect_out` is the other direction: a process of a session connected to
a socket whose listening process is outside the session, in no session
(`listener_session` 0) or in another one. It goes to that session only, and
is sent once per session and listening process; the listener is described in
an `actor` record, with its program and hash. A Wine server that was already
running when the game started is not part of the game's session, and can do
anything to the game on the game's behalf, so this is how it shows up. So do
the display server, the sound server, D-Bus and the Steam client, which a
game also talks to.

An `actor` record follows the first attach-level `access_check` by a process,
and its first `perf`, `uprobe`, `module_load`, `bpf_prog`, `kernel_access`,
`bpf_access`, `connect` or `mapped_file_write` event. The listening process
of a `connect_out` gets one too.

A file mapping shares the file's pages, so a write to a library that a game
has mapped changes the code the game runs. A `mapped_file_write` says so,
and goes only to the sessions that mapped the file. `change` is `open`
(opened for writing), `write` (`write`, `pwrite`, `io_uring`, `splice`,
`copy_file_range` or `fallocate`), `truncate`, `shared_mapping` (mapped
writable and shared, after which writes need no system call), or
`shared_mapping_before` (such a mapping already existed when the session
mapped the file; the actor is then the session's own process). `dev`, `ino`
and `size` are the file's before the change. Each process is reported once
per file and kind of change, and again a second after its last report if it
goes on. About 50 ms after each one, lacd hashes the file again in every
process of those sessions that has it mapped, and prints a new `mapping`
record if the hash changed. Replacing the file, by writing a new one and
renaming it over the old, changes nothing that is mapped and is not
reported.

## Who receives what

Every record is in the journal. A game's report holds the records about its
own session and the records about the machine:

| Records | Go to |
|---|---|
| `platform`, `key`, `existing_bpf_prog(s)`, `existing_module(s)`, `ready`, `kernel_state`, `heartbeat`, `mismatch` | Every game |
| `module_load`, `module_free`, `bpf_prog`, `kernel_access`, `bpf_access` and `unknown` events, and `module` | Every game |
| A `perf` event for a probe placed anywhere, or for an event opened on a whole CPU | Every game |
| `access_check`, `connect`, `connect_out`, `perf` on a process, `exec_map`, `process`, `mapping`, `anon_exec` | The session they are about |
| `mapped_file_write` | Each session that mapped the file, in a record of its own |
| `uprobe` | Each session that maps the file, in a record of its own; every game if none does |
| `existing_perf`, `existing_perf_events` | The session that registered |
| `session` | That session, except lacd's, which goes to every game |
| What is done to lacd itself | Every game |

An `actor` record goes where the event it follows goes. A process that
reaches into one game, or writes to a file it mapped, is described to that
game, and a process that loads a module or an eBPF program is described to
every game. If the same process does both, each receiver gets its own
`actor` record for it. A game is never told which processes reached into
another game.

The same rules apply to every game; there is no setting for them.

## Order

Records are printed in the order lacd has them complete, which for most is
the order things happened in. Reading a file to hash it is left to a thread
of lacd's own, so that events never wait for it; an `actor`, `mapping` or
`module` record is printed once the files it names are read, and records of
later events, a `heartbeat` among them, can come before it. Within one
process, a `mapping` record still follows the `exec_map` event that led to
it, and an `actor` record the event that made lacd look at the actor.

An `exec_map` event says that something changed, not what the process now
holds. A JIT compiler changes its memory thousands of times a second, so
these are limited to one per process per second, except when a file is
mapped; `suppressed` counts the ones left out. After each one, lacd asks the
kernel for the process's executable mappings and prints `mapping` and
`anon_exec` records for what is new, and it looks once more after the limit
has run out.

An `exec_map` for a file also tells lacd which file it was and its path, as
the process saw it. A file that is no longer mapped when lacd looks, about
50 ms later, or whose process has exited by then, still gets a `mapping`
record, with `"unmapped":true`; `deleted`, `memory_backed` and `writable`
are then as they were when it was mapped. Its hash is of the file at that
path, and only if it is still the file that was mapped, as for module files;
otherwise `hash_error` is `gone` or `changed`. After an `mprotect` the event
has no path, and such a record has `"path":null` and
`"hash_error":"unreadable"`. Mappings that lacd found in the kernel's list
have `"unmapped":false`.

## The format and its version

Every record starts with `version`, the version of the record format, then
`type`:

```json
{"version":1,"type":"session","session":3,"tgid":4211,"uid":1000,"role":"game"}
```

[schema/record.schema.json](schema/record.schema.json) describes every
record type and event kind in JSON Schema (draft 2020-12): each field, its
type and the values it can take. This page says what they mean. The VM
tests check every record lacd prints against the schema, and nothing checks
this page, so where the two disagree about which fields a record has or what
values they take, the schema is right.

The version changes when a record changes in a way that a receiver written
for the old one would misread: a field is taken away or renamed, its type
changes, or it, or one of its values, comes to mean something else. It does
not change when lacd adds a record type, an event kind, a field, or a value
a field can take, such as a new `access`. A receiver ignores a field it does
not know, and skips a record whose `type`, or event whose `kind`, it does
not know. The schema changes with each of these, and keys on `version`: a
record of another version does not meet it.

lac-verify knows the record versions of the source it was built from, today
only 1. It refuses a whole report that holds a record of any other version,
or a record without a version ([verifying.md](verifying.md#reports)). So a
receiver must upgrade lac-verify before its players run a lacd with a newer
record version: every older lac-verify refuses that lacd's reports. That is
why the version changes only for a change an older receiver would misread,
and not for an addition, which an older lac-verify passes on.

The version is the records' own. A report's
[statement](verifying.md#reports) has its own `version`, as do the
attestation and the pieces of event logs and certificates lacd hands out;
each changes on its own. The version is part of each record as printed, and
so of what a report's signature covers, like every other field.

The schema leaves records open to what a later lacd of the same version may
add, so that a receiver that checks records against it, with any validator
of draft 2020-12, accepts them:

- A field it does not list.
- A value it does not list, of a field whose values are a list (`access`,
  `hash_error`, `prog_type` and the like). The schema gives such a field
  only its type; the values lacd prints today are under `x-strict-enum`, a
  keyword of LAC's own, which other validators ignore.

A record whose `type` it does not list, or an event whose `kind` it does not
list, does not meet it, nor does a `mismatch` whose `check` and `problem`
it does not list for a process (they choose the fields as `kind` does). A
receiver that wants to accept those from a later lacd looks at `type` and
`kind` first and checks the records it knows. The tests are stricter: a
field the schema does not list, or a value not under `x-strict-enum`, fails
them ([building.md](building.md#testing-in-a-vm)).

## Events about the kernel

These are not tied to a game: they are reported for every process on the
machine, including the system's own services. systemd, for one, loads eBPF
programs as a matter of routine.

- **`perf`.** `pmu` is the kernel's name for the kind of event: `software`,
  `breakpoint`, `uprobe`, or `cpu` for the processor's own counters. For a
  `breakpoint`, `bp_type` is 1 for reads, 2 for writes, 4 for execution, or a
  sum of those. A user-space probe is placed on a file and fires in every
  process that runs it, so these are reported with `session` 0 whatever they
  were aimed at. Such a probe also gives a `uprobe` event.

  An event opened on a whole CPU rather than on one process observes every
  process that runs on that CPU, games included. It is reported, with
  `session` and `target_tgid` 0, if it can see into user space: if it does
  not exclude user space (`exclude_user`) and either samples with
  `sample_type` holding user registers (4096), the user stack (8192), data
  addresses (8 or 524288) or branches (2048), or is of a kind that traces in
  hardware (`aux`, such as `intel_pt`), or is a breakpoint. An event that
  only counts is not reported. A profiler opens one such event on each CPU,
  so these are reported once per process and kind; `cpu` is the CPU of the
  first, and -1 in other `perf` events for an event that follows its target.
  They are reported whether or not a game is running, and when a game
  registers, those already open are listed for it as `existing_perf`
  records, followed by `existing_perf_events` with their `count`.
- **`uprobe`.** A user-space probe was placed, through tracefs, a perf event
  or an eBPF `uprobe_multi` link. A probe on a file fires in every process
  that runs the code it is on, and an eBPF program attached there can read
  that process's memory. `dev` and `ino` are the file, numbered as in
  `mapping` records, and `offset` is where in it the probe is, in bytes. One
  event is sent per process and file, so for a link that probes a file in
  several places, `offset` is the first. If a session has the file mapped as
  executable, the event goes to that session, with its number in `session`
  and the file's `path`, once for each such session. Otherwise `session` is
  0, `path` is null, and the event goes to every game: a probe can be placed
  before the game maps the file.
- **`module_load`.** `taints` holds the module's own taint flags, using the
  same bits as `tainted` in the platform record: 4096 for a module built
  outside the kernel tree, 8192 for an unsigned one. `from_file` is false
  when the module was handed to the kernel from memory; `path` is then null.
- **`bpf_prog`.** `prog_type` is the kernel's program type, such as
  `kprobe`, `tracing` or `lsm`. The kernel keeps 15 bytes of `name`.
- **`kernel_access`.** `access` is one of `dev_mem`, `kcore`, `msr`,
  `ioport`, `pci_access`, `kexec`, `unsigned_module`, `kprobes`,
  `bpf_read_kernel`, `bpf_write_user`, `debugger_read`, `debugger_write`,
  `acpi_tables` or `mmiotrace`. These are the operations kernel lockdown
  exists to forbid. `allowed` is false when the kernel refused, which
  lockdown does for most of them; the attempt is still a fact about what
  ran on the machine. One event is sent per process, kind and verdict, so a
  process that is refused and later let through has two. Under lockdown,
  ordinary tools that try and fall back, such as `dmidecode` reading
  `/dev/mem`, show up as refused. `unsigned_module` means a module without
  a valid signature was offered to the kernel; with `allowed` true, the
  kernel accepted it.
- **`bpf_access`.** A process other than lacd got a descriptor for one of
  LAC's own eBPF objects, or used one. Root can, and so change what the
  kernel side reports: put its own process in `lac_config` as lacd's, for
  one (see [known limits](known-limits.md)). `object` is `map`, `prog` or
  `link`, `id` the kernel's number for it, and `name` the name LAC gave it,
  which `bpftool` shows cut to 15 bytes; a link has its program's. `access`
  is one of:
  - `open`: got a descriptor for the object, by its id or from where it was
    pinned in a BPF filesystem; for a map, `writable` is true if the
    descriptor lets the map be changed.
  - `read`: looked up a map's entries or keys.
  - `write`: changed, deleted or froze a map's entries.
  - `mmap`: mapped a map into its memory, with `writable` true if it can
    write there. Of LAC's maps only the ring buffer `events` can be mapped;
    whoever can write its first page can make lacd skip events.
  - `pin`: pinned the object in a BPF filesystem, from where others can
    take it.
  - `info`: asked the kernel about the object: its type, name, ids and so
    on.
  - `bind`: bound a map to an eBPF program, which keeps the map for as long
    as the program is there.

  `writable` is false for the others. An attempt that the kernel refuses
  changes nothing, any user may make one, and reporting it would put a
  record in every game's report, so LAC reports only what the kernel lets
  through, as far as it can tell before or after the kernel acts:
  - `open`, `pin` and `mmap` are reported after the kernel's checks. An
    `open` is reported from the last check before the kernel makes the
    descriptor; for a link, which only a process with CAP_SYS_ADMIN may ask
    for by its id, once the kernel has found that it has it. A `pin` is
    reported once the kernel has let the process make a file in the
    directory, an `mmap` once the mapping is made. A security module that
    comes after bpf in the kernel's list (`/sys/kernel/security/lsm`) can
    still refuse an `open` or a `pin` that was reported.
  - `read` and `write` are reported when the bpf() call starts, before the
    kernel checks anything, and only if the descriptor allows it, as the
    kernel decides: by how the descriptor was opened, and never a change to
    a frozen map. They are still reported if the map then cannot do it,
    such as looking up an entry of the ring buffer, which has none, or if
    the entry was not there.
  - `info` and `bind` are reported when the bpf() call starts, before the
    kernel checks anything, whatever it then decides. Both need only a
    descriptor for the object, which the process has.

  All but `open` are reported for any process that has a descriptor,
  including one that was handed it or inherited it and so has no `open`.
  One event is sent per process, object, `access` and `writable`, so a
  process that opened a map read-only and then to change it is reported
  twice. `bpftool prog` and `bpftool map` without an id ask for every
  object there is, LAC's
  among them, and so are reported with an `open` and an `info` for each of
  LAC's; asking for objects that are not LAC's is not reported. LAC's
  objects are known by their ids, which lacd tells the kernel side once it
  has loaded them: another copy of LAC, or anything else, can give its own
  the same names. What is not seen is listed in
  [known limits](known-limits.md).

## Heartbeats

```json
{"version":1,"type":"heartbeat","count":6,"uptime_ns":5072843346,"interval_s":10,"last_seq":42,"dropped":0,
 "hooks_checked":5,"hooks_silent":[],"links_checked":32,"links_lost":[],"links_left_out":[],
 "processes_checked":true,"modules_checked":true,"mismatches":0}
```

| Field | Meaning |
|---|---|
| `count` | Goes up by one each time; a missing number means a missing record |
| `uptime_ns` | Nanoseconds since lacd started, on a clock that does not count time the machine was suspended; a report's statement gives its own `uptime_ns` on the same clock |
| `interval_s` | How often lacd sends a heartbeat, in seconds (`--heartbeat`) |
| `last_seq` | `seq` of the last event lacd printed, so events cut off the end show; `null` if it has printed none |
| `dropped` | Events the kernel side could not queue, since lacd started; `null` if lacd could not read the count. Above 0, monitoring was incomplete; see [dropped events](verifying.md#dropped-events) |
| `hooks_checked` | How many hooks lacd set off before the heartbeat (see below) |
| `hooks_silent` | Hooks that did not notice lacd setting them off, or whose count lacd could not read |
| `links_checked` | How many programs lacd attached; it checks each is still attached |
| `links_lost` | Programs that are no longer attached the way lacd attached them |
| `links_left_out` | Programs lacd did not attach because this kernel lacks the function they attach to; see below |
| `processes_checked`, `modules_checked` | False if lacd could not get the lists to compare |
| `mismatches` | `mismatch` records printed so far |

Before each heartbeat lacd does something harmless that must reach a hook,
such as mapping a page nothing can use, and asks the kernel side whether its
program ran. Five of the thirty-two hooks can be set off this way:
`ptrace_access_check`, `mmap_file`, `file_mprotect`, `perf_event_alloc` and
`bpf_prog_load`. The rest would need a process to be started or a module to
be loaded, and are only covered by `links_lost`.

Three programs attach to kernel functions that a kernel can be built
without. Where the function is missing, lacd starts without the program and
names it in `links_left_out`; `links_checked`, and `programs` in the
`ready` record, are that much lower:

| Program | Function | What is not seen without it |
|---|---|---|
| `lac_uprobe_register` | `uprobe_register` | A user-space probe being placed (`uprobe`); a kernel built without user-space probes has none |
| `lac_bpf_map_mmap` | `bpf_map_mmap` | A process mapping one of LAC's maps into its memory (`bpf_access` with `mmap`) |
| `lac_bpf_end_32` | `__ia32_sys_bpf` | Nothing, on x86, where a kernel without it runs no 32-bit programs; other architectures have no such program |

## Mismatches

Which processes and modules exist is something any user can read, so lacd
does not report it. It reports when what users can read does not match what
the kernel side sees:

| `check` | `problem` | Meaning |
|---|---|---|
| `process` | `not_in_proc` | The kernel side lists a process that `/proc` does not; `reachable` says whether `/proc/<tgid>` can still be opened by number |
| `process` | `not_in_kernel_list` | `/proc` lists a process that the kernel side does not |
| `module` | `not_in_proc_modules` | Another list has a module that `/proc/modules` has no line for |
| `module` | `not_in_sysfs` | Another list has a module that has no entry under `/sys/module` |
| `module` | `not_in_kernel_list` | Another list has a module that the kernel's symbol table does not name |
| `module` | `loaded_but_unlisted` | LAC saw the module loaded and never removed, or found it loaded at startup, and no list has it |

The kernel side lists the modules that the kernel's symbol table names,
which every module is in. That table is read from the same list of modules
as `/proc/modules`, by other code: a line taken out of `/proc/modules` alone
shows, a module taken off the kernel's list does not, unless LAC knows it was
loaded.

lacd compares the lists before each heartbeat. They cannot be read at one
instant, and a process or module that starts or ends meanwhile is in one
and not the other, so a disagreement is only reported once it has been found
twice in a row. When a comparison finds something new, lacd compares again a
second later instead of waiting for the next heartbeat, so a disagreement
that lasts is reported within one heartbeat interval and a second of
starting. A finding made only once is not reported, nor counted anywhere.
Each one is reported once.

## What lacd looks at

Nothing below reads the memory of a process.

- **Mappings of a game process.** The kernel's own list of which files are
  mapped where, the one behind `/proc/<pid>/maps`.
- **Files.** lacd hashes a file with SHA-256 when it is mapped as executable
  in a game process, or is the program of a process that asked for
  attach-level access to a game, or of one of the up to four processes that
  started that one. It reaches the file through the process's `/proc` entry,
  so it reads the file that is actually in use even if it was since renamed,
  replaced or deleted.
- **Module files.** There is no such `/proc` entry for a module. The kernel
  side notes which file the kernel read and when that file last changed, and
  lacd hashes the file at that path only if it is still the same one,
  unchanged. Otherwise the `module` record has `"hash_error":"changed"`.
- **Not hashed:** files that only ever existed in memory (`memfd`, shared
  anonymous memory) and modules loaded from memory, since reading them would
  be reading memory; anything that is not an ordinary file; files over 4 GiB;
  files that change while they are being read; module files whose path is
  longer than 4095 bytes (`path-too-long`). The record then has
  `"sha256":null` and a `hash_error` saying which. Files are read one at a
  time; if 512 are already waiting when another is due, that one is not read,
  and its `hash_error` is `busy`.

The kernel side records the program of an `actor` too: its path, as the
actor saw it, and which file it was. If the process has exited, or runs
another program, by the time lacd looks, lacd hashes the file at that path
only if it is still the same one, unchanged, as for module files; `exe` is
then that path, and the record has `"hash_error":"gone"` or `"changed"` if
the file was deleted or replaced. The kernel side recorded the actor's parent
as well, so `ancestors` is still filled in.

The one exception is a `kernel_access` with `allowed` false. The kernel
usually refuses before the part of the kernel side that can read a path is
asked, so only which file the program was is recorded. If that process has
exited by the time lacd looks, its `actor` record has `"exe":null` and
`"hash_error":"gone"`.

## Modules loaded before lacd

lacd starts before `systemd-modules-load` and udev load modules (see
[installing.md](installing.md#when-it-starts)), and sees those being loaded.
What was loaded before that, by the initramfs, it lists at startup:

```json
{"version":1,"type":"existing_module","name":"vxcan","taint":"","build_id":"f4bb98dbfaccf376d396eccf04a7e0fd1f9861b9",
 "path":"/lib/modules/6.12.0/kernel/drivers/net/can/vxcan.ko.xz","sha256":"…","build_id_matches":true}
```

| Field | Meaning |
|---|---|
| `taint` | The kernel's letters for the module's taint flags, as in `tainted_modules`; empty for none |
| `build_id` | The build ID the kernel has for the module, from `/sys/module/<name>/notes`; `null` if it shows none |
| `path` | The file `modules.dep` names for the module under `/lib/modules/<release>`, which is the file `modprobe` loads; `null` with `"hash_error":"no file"` if it names none |
| `sha256` | That file's hash, as it is on disk |
| `build_id_matches` | Whether the build ID in that file, compressed or not, is `build_id`; `null` if either could not be had |

The file on disk now is not proof of what was loaded. A matching build ID
says that the module was loaded from that file or from one built the same;
`false` says it was not loaded from this file. Every module in
`/proc/modules`, under `/sys/module` or in the kernel's symbol table is
listed, and joins the modules the lists are
[compared with](#mismatches). The records are printed once their files are
read, after `ready`; `existing_modules` comes after the last of them.

## The platform record

`lacd --platform` prints only this record and needs no privileges. It states
what the machine says about its boot chain:

| Field | Meaning |
|---|---|
| `secure_boot`, `setup_mode` | The firmware's Secure Boot state |
| `lockdown` | Kernel lockdown mode: `none`, `integrity` or `confidentiality` |
| `tainted` | The kernel's taint flags; 0 means untainted |
| `tainted_modules` | Loaded modules that carry taint flags, with the kernel's letters for them: `O` built outside the kernel tree, `E` unsigned, `P` proprietary |
| `tpm_version` | Major version of the TPM, if there is one |
| `db` | Keys the firmware trusts to start a boot loader |
| `mok` | Keys the shim boot loader trusts on top of those; the machine's owner can add to these |
| `iommu` | Whether devices reach memory through an IOMMU; see below |

`lockdown`, `tainted` and `iommu` are as they were when lacd started;
`kernel_state` records carry later changes, which lacd looks for every two
seconds and after each module load.

A device that writes to memory directly (DMA), such as a PCIe card made to
cheat, can read a game's memory without the kernel seeing it. An IOMMU that
translates the device's addresses limits it to the memory its driver gave it.
`iommu` is:

```json
{"units":["dmar0"],"groups":{"DMA-FQ":10,"identity":1},"passthrough":[{"device":"0000:00:09.0","id":"1234:11e8","class":"0x00ff00"}],"dma_protection":null}
```

| Field | Meaning |
|---|---|
| `units` | The IOMMUs the kernel uses: `dmar*` for Intel VT-d, `ivhd*` for AMD-Vi; empty if none |
| `groups` | How many of the kernel's IOMMU groups have each domain type: `DMA` and `DMA-FQ` translate, `identity` is passthrough (the device reaches all of memory), `blocked` reaches nothing, `unknown` belongs to a virtual machine; `unreadable` counts groups whose type lacd could not read |
| `passthrough` | The devices in `identity` groups, with their PCI vendor:device ID and class; `id` and `class` are `null` for a device that is not PCI |
| `dma_protection` | Whether the kernel keeps Thunderbolt and USB4 devices from DMA until they are approved; `null` without such ports |

Root can switch a group whose devices have no driver to passthrough while the
machine runs, so a change shows up as a `kernel_state` record. So does a
device plugged in later, since it gets a group of its own.

`mok` is read from `/sys/firmware/efi/mok-variables/MokListRT`, where the
kernel shows shim's whole list (shim 15.3 and later); that file is readable
by root only, so `lacd --platform` run by another user, or an older shim,
reads shim's run-time copy in efivarfs instead: `MokListRT`, then
`MokListRT1`, `MokListRT2` and so on, which shim splits a long list into,
joined up.

A field is `null` when the machine does not expose it. Each key is
`x509:<SHA-256 of the certificate>`, or `sha256:<hash>` for one specific
allowed binary; an entry of another kind is `other:<its type's GUID>`, and a
list that ends in the middle of an entry ends with `malformed`. `iommu` is
`null` if lacd could not read the IOMMU directories.

Nothing in this record is proof. It is read on the machine being judged, so
it is only as trustworthy as that machine. An attestation is what a receiver
can check it against: the TPM's registers reflect the Secure Boot state and
the keys in `db` and `mok` whatever the machine claims here. lacd
reports the facts and leaves the verdict to the receiver, which needs its own
list of acceptable keys: a Microsoft root in `db` says little if `mok` also
holds a key the owner enrolled.

