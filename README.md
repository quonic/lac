# LAC: Linux Anti-Cheat

An open-source anti-cheat for Linux, built on eBPF.

LAC reports what other programs do to a game, and what is put into the kernel
underneath it. A game's server receives the reports and decides what counts
as cheating.

- **It only watches.** It never reads the memory of any process, and never
  blocks or kills anything.
- **It only watches what it is asked to.** Its records are about a game that
  registered itself, or about the kernel.
- **It sends nothing anywhere.** The game fetches signed reports and passes
  them on to its own server.

**Status:** early. It is tested end to end in VMs, including a Windows
program of its own under Wine, but has not yet been tried with a real game
under Proton or Wine. There is a Fedora package, and a tarball of static
programs for other distributions; neither is published yet. See
[known limits](docs/known-limits.md).

## What it reports

About a registered game and everything it starts:

- processes that ask for access to it (ptrace, `process_vm_readv`,
  `/proc/<pid>/mem`, …), with the program they run and its hash;
- every file mapped as executable, with its hash, executable memory that no
  file backs, and memory made executable after it was written;
- performance counters, hardware breakpoints and probes aimed at it;
- changes to the files it has mapped as executable;
- outside processes connecting to its unix sockets, such as Wine's server's,
  and its own connections to processes outside it.

About the whole machine, since kernel code can read any process:

- kernel modules and eBPF programs loaded;
- processes opening a way into kernel or physical memory, such as `/dev/mem`;
- performance events on a whole CPU that can see into user space, and
  user-space probes placed anywhere;
- changes to the kernel's taint flags and lockdown mode;
- whether an IOMMU keeps devices from reading memory directly.

And about itself: it checks that its hooks still run, that what the kernel
side sees matches `/proc` and `/sys`, and prints a heartbeat, so that
silence can be told from being stopped. Any other process that gets hold of
its eBPF maps, programs or links, or of lacd itself, is reported too.

Every record and field is described in [records](docs/records.md), and in
JSON Schema in [docs/schema](docs/schema/).

## How it fits together

```
         the player's machine                     the game's server
┌────────────────────────────────────────┐       ┌─────────────────┐
│ kernel ──eBPF──▶ lacd ◀──socket── game │──────▶│   lac-verify    │
│                   │                    │ signed│                 │
│                  TPM                   │reports│ decides what to │
│                                        │       │ do about it     │
└────────────────────────────────────────┘       └─────────────────┘
```

1. **lacd** runs as a systemd service with five of root's capabilities and no
   network. It loads the eBPF programs and keeps a signed log of records for
   each registered game.
2. **The game** registers with lacd, either with one call from the client
   library or by being started through `lac run`.
3. **The game** fetches its records from lacd, signed, with a nonce from its
   server, and passes them on.
4. **The server** checks them with `lac-verify`. It can also have the
   machine's TPM vouch for lacd's key, check that the TPM is one its maker
   certified, and replay the TPM's event log to learn what the machine
   booted. A firmware TPM's certificate, which its maker hands out online,
   is fetched by the machine's owner with `lac-ek-fetch`, or by the server
   with `lac-verify ek-url`.

## For game developers

Register from C (or any language that can call C):

```c
#include <lac_client.h>

uint64_t session;
int err = lac_register(NULL, &session);
```

Or, for a game that cannot build the library in, such as a Windows game under
Proton, set its Steam launch options to:

```
lac run %command%
```

Then fetch reports and hand them to your server:

```c
char reply[LAC_REPLY_MAX];
long n = lac_report(NULL, after, nonce, reply, sizeof(reply));
```

```sh
# on the server
lac-verify report --nonce <nonce> --after <after> [--key <key>] [--chain <chain>] < reply
```

Link with `-llac_client`. The client library is MPL-2.0: your game keeps its
own license. [Integrating a game](docs/game-integration.md) and
[verifying evidence](docs/verifying.md) walk through the rest.

## Installing

LAC needs Linux 6.12 or later with BTF and the BPF LSM active (`bpf` in
`/sys/kernel/security/lsm`). There are three ways in, all described in
[installing](docs/installing.md):

- **On Fedora**, the RPM, which for now you build yourself
  ([packaging/rpm](packaging/rpm/README.md)).
- **Elsewhere**, a tarball of static programs, made with `make dist-bin`,
  that unpacks into `/usr/local`.
- **From the source**, with the tools [building](docs/building.md) lists:

  ```sh
  git submodule update --init
  make
  sudo make install
  sudo systemctl daemon-reload
  sudo systemctl enable --now lacd
  ```

## Documentation

| Document | For |
|---|---|
| [Building and testing](docs/building.md) | Build requirements, tarballs, VM tests, checking a real machine's TPM, refreshing the EK roots |
| [Installing and running lacd](docs/installing.md) | The package, the tarball, the source, the service's privileges, EK certificates for firmware TPMs, IMA's log, SELinux |
| [Integrating a game](docs/game-integration.md) | Registering, `lac run`, Proton and the Steam Linux Runtime, the socket protocol |
| [Verifying evidence](docs/verifying.md) | Checking reports, attestations, the TPM's maker and the boot event log on a server |
| [Records](docs/records.md) | Every record lacd prints and what its fields mean |
| [Schemas](docs/schema/) | JSON Schemas of the records, of lac-verify's verdicts and of its state file |
| [Known limits](docs/known-limits.md) | What LAC does not see or has not been tried with |
| [Trying a real game under Proton](docs/real-game.md) | The checklist for a run with a real game and Steam |
| [The Fedora package](packaging/rpm/README.md) | Building, testing and publishing the RPM |
| [Source layout and licenses](docs/source-layout.md) | What each directory holds and its license |

## License

`bpf/` is GPL-2.0-only, `client/` is MPL-2.0, and the rest is
AGPL-3.0-or-later; the pinned libbpf in `third_party/` keeps its own. See
[source layout and licenses](docs/source-layout.md) for why.
