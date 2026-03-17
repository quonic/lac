# lac

An open-source anti-cheat for Linux, built on eBPF.

lac reports what other programs do to a game process. It never reads the
memory of any process, it never blocks or kills anything, and it only records
events whose target is a process that registered itself. What counts as
cheating is decided by whoever receives the reports.

**Status:** early. A game can register itself, and lac then reports any
process asking for access to it or to anything it starts (ptrace attach,
`process_vm_readv` and `process_vm_writev`, opening `/proc/<pid>/mem`, reading
its procfs layout files). Reports are printed locally; nothing is signed or
sent anywhere yet.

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

- Linux 6.5 or later, built with BTF and with the BPF LSM active (`bpf` in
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
| `event` | Something asked for access to a registered process | `session`, `target_tgid`, `access` (`attach` or `read`), `actor_*` |

In an event, `actor_session` is 0 unless the actor is itself part of a
registered game; when it equals `session`, the game is touching its own
processes. Sequence numbers are assigned before an event is queued, so a gap
in `seq` means events were dropped.

### The platform record

`lacd --platform` prints only this record and needs no privileges. It states
what the machine says about its boot chain:

| Field | Meaning |
|---|---|
| `secure_boot`, `setup_mode` | The firmware's Secure Boot state |
| `lockdown` | Kernel lockdown mode: `none`, `integrity` or `confidentiality` |
| `tainted` | The kernel's taint flags; 0 means untainted |
| `tpm_version` | Major version of the TPM, if there is one |
| `db` | Keys the firmware trusts to start a boot loader |
| `mok` | Keys the shim boot loader trusts on top of those; the machine's owner can add to these |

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
- Only the first `MokListRT` variable is read; shim splits very long lists
  across several.
