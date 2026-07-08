# lac

An open-source anti-cheat for Linux, built on eBPF.

lac reports what other programs do to a game process, and what is put into
the kernel underneath it. It never reads the memory of any process, it never
blocks or kills anything, and it only records events whose target is a
process that registered itself or the kernel itself. What counts as cheating
is decided by whoever receives the reports.

**Status:** early. A game can register itself, and lac then reports, for that
game and everything it starts:

- any process asking for access to it (ptrace attach, `process_vm_readv` and
  `process_vm_writev`, opening `/proc/<pid>/mem`, reading its procfs layout
  files), with the program that process is running and its hash;
- every file it has mapped as executable, with its hash, including libraries
  loaded before it registered;
- executable memory that no file backs, and memory made executable after it
  was written;
- performance counters, hardware breakpoints and probes aimed at it.

Code running in the kernel can read any process, so lac also reports, for the
whole machine and from the moment it starts:

- every kernel module loaded, with the file it came from and that file's
  hash, or the fact that it came from memory;
- every eBPF program loaded;
- every process that opens a way into kernel or physical memory, such as
  `/dev/mem`;
- changes to the kernel's taint flags and lockdown mode.

Reports are printed locally; nothing is signed or sent anywhere yet.

## Layout

| Path | What it is | License |
|---|---|---|
| `bpf/` | Kernel-side eBPF programs (C) | GPL-2.0-only |
| `lacd/` | Daemon that loads them and prints records (Odin) | AGPL-3.0-or-later |
| `client/` | Library a game builds in to register itself (C) | MPL-2.0 |
| `tests/fixtures/` | A stand-in game and a stand-in cheat, for the tests | AGPL-3.0-or-later |
| `tests/vm/`, `tools/vmtest` | End-to-end tests that run in a VM | AGPL-3.0-or-later |
| `tools/check-bpf-no-usermem` | Build check: the BPF object cannot touch user memory | AGPL-3.0-or-later |
| `third_party/libbpf` | Pinned libbpf, linked statically | LGPL-2.1 OR BSD-2-Clause |

Why three licenses:

- The kernel only loads LSM programs that declare a GPL-compatible license,
  and AGPL-3.0 is not compatible with the kernel's GPL-2.0, so `bpf/` is
  GPL-2.0-only.
- The client is linked into games. Under MPL-2.0, changes to the client's own
  files must be published, but the game it is linked into keeps its own
  license.

## Requirements

- Linux 6.9 or later, built with BTF and with the BPF LSM active (`bpf` in
  `/sys/kernel/security/lsm`).
- To build: `clang`, `llvm-objdump`, `bpftool`, `odin`, a C compiler, and the
  development files for libelf and zlib.
- To test: `virtme-ng`, QEMU, and access to `/dev/kvm`. No root on the host.

## Building

```sh
git submodule update --init
make
```

## Testing

```sh
make vm-test
```

This boots the host's kernel in a throwaway guest, runs `tests/vm/guest.sh` as
root inside it, and exits 0 only if every test passed. The guest sees the host
filesystem read-only under a discarded overlay. Output is one `ok` / `not ok`
line per test, ending in `LAC_VM_RESULT=pass` or `fail`; the full log is kept
in `build/vm-test.log`.

- `LAC_KERNEL=v6.12 make vm-test` boots another kernel (a version to download,
  or a path to a kernel image).
- `LAC_VM_TIMEOUT=600 make vm-test` changes the time limit in seconds.

Do not load the BPF programs or run the fixtures on a machine you care about;
`guest.sh` refuses to run outside the guest for that reason.

## Using it

The daemon needs root. It listens on `/run/lac/lacd.sock` unless told
otherwise:

```sh
build/lacd [--socket <path>]
```

A game registers with one call from `client/lac_client.h`:

```c
uint64_t session;
int err = lac_register(NULL, &session);
```

The kernel tells lacd which process is on the other end of the socket, so a
process can only register itself. Registration covers the process, its
threads, and every process it starts afterwards, until they exit.

On the wire, registration is one packet each way on a `SOCK_SEQPACKET` unix
socket: `register`, answered by `ok <session id>` or `error <reason>`.

## Output

lacd prints one JSON object per line.

| `type` | When | Notable fields |
|---|---|---|
| `platform` | At startup | See below |
| `ready` | Hooks attached and socket open | `programs`, `socket` |
| `session` | A game registered | `session`, `tgid`, `uid` |
| `event` | The kernel side saw something | `seq`, `kind`, and the fields of that kind |
| `actor` | A process first did something from the list below | `exe`, `sha256`, `ancestors` |
| `mapping` | A file is newly mapped as executable in a game process | `path`, `sha256`, `deleted`, `memory_backed` |
| `anon_exec` | A game process's executable memory without a file changed | `regions`, `bytes`, `writable_regions` |
| `module` | After a `module_load` event | `name`, `path`, `sha256` |
| `kernel_state` | The taint flags or the lockdown mode changed | `tainted`, `lockdown` |

Events come straight from the kernel side and carry a sequence number that is
assigned before the event is queued, so a gap in `seq` means events were
dropped. Their `kind` is one of:

| `kind` | Meaning | Notable fields |
|---|---|---|
| `access_check` | A process asked for access to a game process | `session`, `target_tgid`, `access` (`attach` or `read`), `actor_*` |
| `exec_map` | A game process is gaining executable memory, or making executable memory writable | `via` (`mmap` or `mprotect`), `anonymous`, `writable`, `suppressed` |
| `process` | A process joined the session, switched programs, or ended | `change` (`fork`, `exec` or `exit`), `tgid`, `parent_tgid` |
| `perf` | A performance event was opened on a game process, or a user-space probe was placed anywhere | `session`, `target_tgid`, `pmu`, `config`, `bp_type`, `actor_*` |
| `module_load` | A kernel module was loaded | `name`, `taints`, `from_file`, `path`, `actor_*` |
| `bpf_prog` | An eBPF program was loaded | `prog_type`, `attach_type`, `name`, `actor_*` |
| `kernel_access` | A process opened a way into kernel or physical memory | `access`, `actor_*` |

In an `access_check`, `actor_session` is 0 unless the actor is itself part of
a registered game; when it equals `session`, the game is touching its own
processes.

An `actor` record follows the first attach-level `access_check` by a process,
and its first `perf`, `module_load`, `bpf_prog` or `kernel_access` event.

An `exec_map` event says that something changed, not what the process now
holds. A JIT compiler changes its memory thousands of times a second, so
these are limited to one per process per second, except when a file is
mapped; `suppressed` counts the ones left out. After each one, lacd asks the
kernel for the process's executable mappings and prints `mapping` and
`anon_exec` records for what is new, and it looks once more after the limit
has run out.

### Events about the kernel

These are not tied to a game: they are reported for every process on the
machine, including the system's own services. systemd, for one, loads eBPF
programs as a matter of routine.

- **`perf`.** `pmu` is the kernel's name for the kind of event: `software`,
  `breakpoint`, `uprobe`, or `cpu` for the processor's own counters. For a
  `breakpoint`, `bp_type` is 1 for reads, 2 for writes, 4 for execution, or a
  sum of those. A user-space probe is placed on a file and fires in every
  process that runs it, so these are reported with `session` 0 whatever they
  were aimed at.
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
  exists to forbid; one event is sent per process per kind.
  `unsigned_module` means the kernel accepted a module without a valid
  signature.

### What lacd looks at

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
  files that change while they are being read. The record then has
  `"sha256":null` and a `hash_error` saying which.

An `actor` whose process had already exited has `"exe":null` and
`"hash_error":"gone"`. The kernel side recorded its parent at the time, so
`ancestors` is still filled in.

### The platform record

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

`lockdown` and `tainted` are as they were when lacd started; `kernel_state`
records carry later changes, which lacd looks for every two seconds and after
each module load.

A field is `null` when the machine does not expose it. Each key is
`x509:<SHA-256 of the certificate>`, or `sha256:<hash>` for one specific
allowed binary.

Nothing in this record is proof. It is read on the machine being judged, so
it is only as trustworthy as that machine until a TPM quote backs it. lacd
reports the facts and leaves the verdict to the receiver, which needs its own
list of acceptable keys: a Microsoft root in `db` says little if `mok` also
holds a key the owner enrolled.

## Known limits

- A new child process can be looked up by id for an instant before it is
  marked as part of the session.
- A process that attaches and exits before lacd has looked at it is reported
  without its program's name and hash. Its parent is still identified.
- Hashing runs on lacd's only thread. While it hashes a large file, events
  wait in a 1 MiB buffer; if that fills up, events are dropped, which shows as
  a gap in `seq`.
- A mapping that is removed again within 50 ms produces an `exec_map` event
  but no `mapping` record.
- Changing the pages of a file that is already mapped is not detected.
- Events about the kernel start when lacd does. Modules loaded earlier appear
  only in `tainted_modules`, and only if they carry a taint flag; eBPF
  programs loaded earlier are not listed at all.
- A performance event opened on a whole CPU instead of on a process observes
  the game too, and is not reported.
- User-space probes created through tracefs are not reported. Probes attached
  as an eBPF link show up only as the `bpf_prog` event of their program.
- `kernel_access` covers what the kernel allowed. With lockdown on, the
  kernel refuses most of these operations before lac is asked, and a refused
  attempt is not reported.
- On kernels before 6.11, a module's file is compared by inode and size only,
  not by when it last changed.
- A module whose path is longer than 255 bytes is reported without its path
  and is not hashed.
- Only the first `MokListRT` variable is read; shim splits very long lists
  across several.
