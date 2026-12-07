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
- performance counters, hardware breakpoints and probes aimed at it;
- any process from outside connecting to a unix socket that one of its
  processes listens on.

Code running in the kernel can read any process, so lac also reports, for the
whole machine and from the moment it starts:

- every kernel module loaded, with the file it came from and that file's
  hash, or the fact that it came from memory;
- every eBPF program loaded;
- every process that opens a way into kernel or physical memory, such as
  `/dev/mem`;
- changes to the kernel's taint flags and lockdown mode;
- whether an IOMMU keeps the machine's devices from reading memory directly,
  and any device switched to passthrough while it runs.

And it checks what it is told:

- that the processes and modules the kernel side sees are the ones `/proc`
  and `/sys` list;
- that its own hooks are still attached and still run;
- and it prints a heartbeat, so that silence can be told from being stopped.

A game fetches the records about itself and about the machine from lacd,
signed, and passes them to whoever judges it, typically its own server. That
receiver checks them with `lac-verify`, can ask the machine's TPM to vouch
for the key they were signed with, can check that the TPM is one its maker
certified, and can replay the TPM's event log to learn what the machine
booted. lac itself sends nothing anywhere.

A game that cannot register itself, such as a Windows game under Proton, is
started through a launcher that registers for it. lacd installs as a systemd
service that keeps five of root's capabilities and has no network.

## Layout

| Path | What it is | License |
|---|---|---|
| `bpf/` | Kernel-side eBPF programs (C) | GPL-2.0-only |
| `lacd/` | Daemon that loads them and prints records (Odin) | AGPL-3.0-or-later |
| `lacd/crosscheck/` | The comparisons between lists, with unit tests | AGPL-3.0-or-later |
| `evidence/` | The format of signed reports and attestations, the checks on them, and the requirements a receiver can add, with unit tests | AGPL-3.0-or-later |
| `verify/` | `lac-verify`, which runs those checks for a receiver | AGPL-3.0-or-later |
| `tpm/` | Speaks to the TPM; used by lacd and lac-hwcheck | AGPL-3.0-or-later |
| `hwcheck/` | `lac-hwcheck`, which tries the TPM checks on a real machine | AGPL-3.0-or-later |
| `ekroots/`, `tools/update-ek-roots` | The TPM makers' certificate authorities that EK certificates are checked against, built into lac-verify and lac-hwcheck, and the script that fetches them | AGPL-3.0-or-later |
| `client/` | Library a game builds in to register itself and fetch its reports (C) | MPL-2.0 |
| `client/lac/` | `lac`, the same as a program, for games that cannot build the library in (Odin) | MPL-2.0 |
| `packaging/` | The systemd unit and an SELinux policy module | AGPL-3.0-or-later |
| `tests/fixtures/` | Stand-in games and a stand-in cheat, for the tests | AGPL-3.0-or-later |
| `tests/vm/`, `tools/vmtest` | End-to-end tests that run in a VM | AGPL-3.0-or-later |
| `tools/check-bpf-no-usermem` | Build check: the BPF object cannot touch user memory | AGPL-3.0-or-later |
| `tools/selinux-link` | Build check: the SELinux module fits this machine's policy | AGPL-3.0-or-later |
| `third_party/libbpf` | Pinned libbpf, linked statically | LGPL-2.1 OR BSD-2-Clause |

Why three licenses:

- The kernel only loads LSM programs that declare a GPL-compatible license,
  and AGPL-3.0 is not compatible with the kernel's GPL-2.0, so `bpf/` is
  GPL-2.0-only.
- The client is linked into games, or shipped with them. Under MPL-2.0,
  changes to the client's own files must be published, but the game keeps its
  own license.

## Requirements

- Linux 6.9 or later, built with BTF and with the BPF LSM active (`bpf` in
  `/sys/kernel/security/lsm`).
- To build: `clang`, `llvm-objdump`, `bpftool`, `odin`, a C compiler, and the
  development files for libelf and zlib.
- To test: `virtme-ng`, QEMU, and access to `/dev/kvm`. No root on the host.
  With `swtpm` installed the guest gets a software TPM and the attestation
  tests run; without it they are skipped. Those tests also use `openssl` and
  `xxd`. Three more groups of tests run only if what they need is there:
  games in containers (`bwrap`), games in the Steam Linux Runtime (Steam's
  "sniper" runtime, installed for the current user), and lacd in its SELinux
  domain (`checkpolicy`, `policycoreutils`, and a machine that uses SELinux).

## Building

```sh
git submodule update --init
make
```

## Testing

```sh
make vm-test
```

`make` also runs the unit tests of `lacd/crosscheck` and `evidence`, which
need no VM.

`make vm-test` boots the host's kernel in a throwaway guest, runs `tests/vm/guest.sh` as
root inside it, and exits 0 only if every test passed. The guest sees the host
filesystem read-only under a discarded overlay. Output is one `ok` / `not ok`
line per test, ending in `LAC_VM_RESULT=pass` or `fail`; the full log is kept
in `build/vm-test.log`.

- `LAC_KERNEL=v6.12 make vm-test` boots another kernel (a version to download,
  or a path to a kernel image).
- `LAC_VM_TIMEOUT=600 make vm-test` changes the time limit in seconds.
- `LAC_STEAM_RUNTIME=<directory> make vm-test` names the Steam Linux Runtime
  to test in; empty for none.

In these tests lacd runs with the capabilities its systemd unit leaves it,
which the script reads from the unit.

```sh
make vm-test-service
```

boots the same guest with systemd in charge, installs lac into it with
`make install`, and tests lacd as the service: started from its unit, with
everything the unit takes away. This uses a mode that virtme-ng calls
experimental, and the guest starts this machine's own services as well, since
its files are this machine's; it has passed here and may not everywhere. Its
log is `build/vm-test-service.log`.

Do not load the BPF programs or run the fixtures on a machine you care about;
`guest.sh` refuses to run outside the guest for that reason.

### Testing on real hardware

The VM tests only ever see a software TPM and the firmware QEMU boots with.
`lac-hwcheck` tries the same TPM checks on a real machine's TPM and
firmware. It loads no eBPF and needs no lacd: it reads the TPM's registers
and event log, and has the TPM make keys it does not keep, sign with them
and answer challenges made for them.
Copy the project to the machine, then:

```sh
make
sudo build/lac-hwcheck --save hwcheck-results
```

Instead of root, membership of the group that owns `/dev/tpmrm0` (`tss` on
most distributions) is enough. It prints one `ok` / `not ok` line per check,
then lines starting with `#` about what it found, and exits 0 only if every
check passed. `--save` writes what it fetched and what the checks made of it
to a new directory; those files identify the machine, so share them only with
people you would tell that to.

If the only check that fails is that the EK certificate chains to a TPM
maker's root lac knows, the `# issued by:` line names the authority that is
missing from `ekroots/`. `--ek-roots <directory>` checks against the
certificates in a directory instead, as lac-verify's option does.

Firmware TPMs (AMD's and Intel's, built into the processor) often hold no
certificate for their EK; their makers hand it out online. `--ek-cert <file>`
checks one fetched that way, as lac-verify's option does. tpm2-tools fetches
it, which tells the maker which TPM is asking:

```sh
sudo tpm2_createek -G rsa -u ek.pub -c ek.ctx
sudo tpm2_getekcertificate -u ek.pub -o ek.der
sudo build/lac-hwcheck --ek-cert ek.der
```

`tpm2_getekcertificate` asks the TPM who made it, so it needs the same
access as lac-hwcheck. On an AMD processor's TPM, the certificate this
fetches chains to the AMD roots built in.

## Installing

```sh
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now lacd
```

`make install` puts `lacd`, `lac` and `lac-verify` in `/usr/local/bin`, the
client's header and a static library for it in `/usr/local/include` and
`/usr/local/lib`, and `lacd.service` where systemd looks for units. `PREFIX`
and `DESTDIR` work as usual; the directories can also be set one by one, see
the top of the `Makefile`.

To take it out again, stop the service first, then remove the files with the
same `PREFIX` and `DESTDIR` it was installed with:

```sh
sudo systemctl disable --now lacd
sudo make uninstall
sudo systemctl daemon-reload
```

`make uninstall` removes exactly the files `make install` puts there. It does
not stop a running lacd, and it leaves the directories, which other software
uses too.

The unit starts lacd as root with five capabilities and nothing else of
root's power:

| Capability | What lacd does with it |
|---|---|
| `CAP_BPF`, `CAP_PERFMON` | Loads and attaches its eBPF programs |
| `CAP_CHECKPOINT_RESTORE` | Opens the files a game has mapped, through `/proc/<pid>/map_files` |
| `CAP_SYS_PTRACE` | Sees which program another user's process is running |
| `CAP_DAC_READ_SEARCH` | Reads a file to hash it, whoever owns it |

It also gives lacd no network, a read-only view of the files, no device but
the TPM, and the system calls a service ordinarily makes plus the two for
eBPF and performance events. lacd's records go to the journal:

```sh
journalctl -u lacd -o cat
```

## Using it

Without the service, the daemon is started by hand, as root. It listens on
`/run/lac/lacd.sock` unless told otherwise:

```sh
lacd [--socket <path>] [--heartbeat <seconds>]
```

`--heartbeat` sets how often lacd checks on itself and prints a heartbeat;
the default is 10 seconds.

A game registers with one call from `client/lac_client.h`:

```c
uint64_t session;
int err = lac_register(NULL, &session);
```

The kernel tells lacd which process is on the other end of the socket, so a
process can only register itself. Registration covers the process, its
threads, and every process it starts afterwards, until they exit.

lacd registers itself as session 1 when it starts, so that a process reaching
into lacd is reported the same way. Games are numbered from 2. At most 32
sessions exist at a time; a game and everything it starts is one.

With `NULL` for the path, the client looks for lacd where the environment
variable `LAC_SOCKET` says, or else at `/run/lac/lacd.sock`.

### Games that cannot register themselves

A game under Wine or Proton is a Windows program and cannot call the client
library, and some games nobody is going to rebuild. `lac` registers for them:

```sh
lac run [--require] [--] <command> [<argument>...]
```

It registers itself and then becomes the command. Registration covers
everything a process starts, so the session is the command and all that comes
of it. As a game's launch options in Steam:

```
lac run %command%
```

For a game under Proton, what Steam starts there is the Steam Linux Runtime,
then Wine, Wine's server, and the game, so all of them are in the session.

- If lacd cannot be reached, `lac run` says so and starts the command all the
  same; the game finds out when it asks for a report. With `--require` it
  exits with status 125 instead.
- `lac report <after> <nonce>`, `lac attest <nonce>`, `lac eventlog` and
  `lac activate <challenge>` print exactly what `lac_report()`,
  `lac_attest()`, `lac_event_log()` and `lac_activate()` return
  (`lac eventlog` every piece, one per line), for a process of the
  session to run and pass on. Wine starts Linux programs as well as Windows
  ones, so a game under Wine can run `lac` itself.
- `lac` is one file with no libraries to find, so that it runs inside a
  container, where the libraries are other ones. The Steam Linux Runtime
  does not show a game the machine's `/usr`, so a game ships its own copy.
- The Steam Linux Runtime does not show a game `/run/lac` either. `lac run`
  asks it to, by adding the socket's directory to
  `PRESSURE_VESSEL_FILESYSTEMS_RO`. A game in that runtime which registers
  itself and is not started through `lac run` needs that variable set some
  other way.
- Process ids in a container can differ from the machine's. lacd is told who
  is calling by the kernel, and its records carry the machine's ids.

### Reports

lacd keeps a log for each session: the records about that session, and the
records about the machine, including those from before the game registered.
Records about other games are not in it. The game fetches the log in pieces
and passes each piece on:

```c
char reply[LAC_REPLY_MAX];
long n = lac_report(NULL, after, nonce, reply, sizeof(reply));
```

`after` is the number of the last record the receiver already has, 0 at the
start. `nonce` comes from the receiver and is new each time. The reply is
text: the records, one per line, then two lines from lacd:

```json
{"type":"statement","version":1,"session":3,"after":74,"first":75,"last":80,"latest":80,"prev_chain":"172f…","chain":"bdd6…","nonce":"55fe…","key":"e104…"}
{"type":"signature","alg":"ed25519","sig":"48b9…"}
```

Every record's chain value is the SHA-256 of the previous chain value and the
record, so the signature over `chain` covers each record up to `last`, in
order. The receiver runs:

```sh
lac-verify report --nonce <nonce> --after <after> [--key <key>] [--chain <chain>] < reply
```

It prints a verdict, then the records if the reply is valid, and exits 0 only
then:

```json
{"valid":true,"session":3,"first":75,"last":80,"latest":80,"lost":0,"continuous":true,"key":"e104…","chain":"bdd6…"}
```

The receiver keeps `last`, `key` and `chain` and passes them as `--after`,
`--key` and `--chain` the next time. That is what makes a later reply have to
continue the earlier one. It asks again while `last` is below `latest`.

- `lost` counts records lacd no longer had. A session's log holds the newest
  1 MiB; a game that fetches too rarely loses the oldest, and the receiver
  sees how many.
- `continuous` is false when the reply could not be tied to the previous one
  or to the start of the log: records were lost, or no `--chain` was given.
- The key is made when lacd starts and exists only in its memory. A new key
  means lacd was restarted, and every game has to register again.

A valid report says the records are what the holder of that key recorded,
complete and in order. It does not say who holds the key.

### Requirements

A receiver that wants lac-verify to read the records as well can name what
the machine must show:

```sh
lac-verify report --nonce <nonce> --after <after> ... --require iommu < reply
```

The verdict then lists the requirements this reply shows unmet, and the exit
status is 3 if there are any. The reply is still valid, and `last`, `key` and
`chain` are still the ones to pass next time.

```json
{"valid":true,"session":3,"first":1,"last":80,"latest":80,"lost":0,"continuous":true,"key":"e104…","chain":"bdd6…","unmet":["iommu"]}
```

| Requirement | Met when |
|---|---|
| `iommu` | The machine has an IOMMU, every group of devices it has is translated (`DMA` or `DMA-FQ`), blocked or managed by a virtual machine, and none is in passthrough. |

A requirement is unmet if any record in the reply says otherwise, which
includes a `kernel_state` record from while the receiver was not asking, or if
the reply starts at the beginning of the log and nothing in it says either
way. A later reply that says nothing new leaves it met; the receiver has seen
the state in the earlier ones.

These are self-reported, like the platform record they read. They are one
reading of the records, for receivers that want it: some machines put a
device in passthrough on their own, often an integrated graphics chip, and a
receiver that accepts that reads the `iommu` object itself.

### Attestation

For that, the receiver can have the machine's TPM vouch for the key:

```c
long n = lac_attest(NULL, nonce, reply, sizeof(reply));
```

```sh
lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] < reply
```

```json
{"valid":true,"ak":"04c4…","reset_count":1,"restart_count":0,"firmware_version":"2024…","pcrs":{"0":"e21b…","1":"4ad4…"},
 "ek":{"verified":true,"template":"L-1",…}}
```

The TPM signs a quote of its platform configuration registers, which the
firmware, boot loader and kernel extend with what they load, together with a
hash of lacd's key and the nonce. `ak` is the TPM's signing key; it is the
same every time on the same TPM, so the receiver remembers it per machine and
passes it as `--ak` from then on.

A valid attestation says: a machine holding this TPM key booted into the state
these register values describe, and after the nonce was issued something on
it asked the TPM to vouch for this report key. It does not say that the
something was lacd. That follows only if the boot state is one in which
nothing else could have asked, and judging that from the register values is
the receiver's job, as is deciding which states it accepts. lac-verify checks
the signatures and that everything matches; it does not judge.

lacd asks the TPM at most once a second.

### The TPM's maker

A software TPM quotes as well as a chip does. What tells them apart is the
endorsement key (EK): a key the TPM makes from a seed burned in at the
factory, and for which the maker issued a certificate, usually kept in the
TPM. lacd has the TPM make its EKs from the TCG's standard templates when it
starts, reads the certificates the TPM holds, and puts both in every
attestation. lac-verify checks that a certificate is for one of those keys
and chains to a TPM maker's root:

```sh
lac-verify attest … [--ek-roots <directory>] [--ek-cert <file>] < attestation
```

```json
"ek":{"verified":true,"template":"L-1","certificate":"x509:9f2c…","manufacturer":"id:49465800","model":"…","version":"…",
      "issuer":"CN=Infineon OPTIGA(TM) RSA Manufacturing CA …","root":"CN=Infineon OPTIGA(TM) RSA Root CA,…",
      "not_before":"…","not_after":"…","public":"0001000b…"}
```

| Field | Meaning |
|---|---|
| `verified` | The certificate is for the TPM's EK and chains to a known root |
| `problem` | Why not: `no endorsement key`, `no certificate`, `certificate not readable`, `malformed endorsement key`, `key does not match`, `unknown issuer`, `unsupported signature algorithm`, `bad signature`, `unhandled critical extension` |
| `template` | Which TCG template the key was made from: `L-1` (RSA 2048), `L-2` (ECC P-256), `H-3` (ECC P-384) |
| `certificate` | `x509:` and the SHA-256 of the certificate |
| `manufacturer`, `model`, `version` | What the certificate says the TPM is, as the TCG's attributes write it |
| `issuer`, `root` | The authority that issued the certificate, and the root it chains to |
| `not_before`, `not_after` | The certificate's validity |
| `public` | The EK's public area, as the TPM gives it |

What could be read is said even when the check fails, so that `issuer` names
an authority missing from the roots. The chain is checked as of the
certificate's `not_before`: EK certificates outlive the authorities that
issued them, and a TPM is not less genuine when they expire. A failed check
leaves the attestation valid; whether to accept a TPM without a verified EK
is for the receiver to decide.

The roots are those of the TPM makers in the collection Microsoft publishes
for Windows (`TrustedTpm.cab`), plus AMD's, built into lac-verify from
`ekroots/`. `tools/update-ek-roots` fetches them again; `ekroots/MANIFEST`
lists each certificate and where it came from. `--ek-roots` checks against the
certificates in a directory instead. Some firmware TPMs keep no certificate;
their makers hand it out online, and `--ek-cert` passes one in. lac-verify
fetches nothing itself.

A verified EK says that a TPM maker made a TPM with this key. That the TPM
that signed the quote is that TPM takes one more round trip.

### Activation

The EK cannot sign; it can only decrypt, and only what is made for it. The
receiver makes a challenge from the verdict's `ak` and `ek.public`:

```sh
lac-verify challenge --ak <ak> --ek <ek public>
```

```json
{"challenge":"01c00002…","answer":"5e0b…"}
```

It keeps `answer` and sends `challenge` to the game, which has lacd answer
it:

```c
long n = lac_activate(NULL, challenge, reply, sizeof(reply));
```

and passes the reply back, for:

```sh
lac-verify activation --answer <answer> < reply
```

which prints `{"valid":true}` and exits 0 if the reply holds the answer.

The challenge is the answer encrypted to the EK and bound to the signing
key's name, as the TPM's `TPM2_MakeCredential` makes it. A TPM gives the
answer back only if it holds the EK and also has a key loaded by that name.
The name is a digest of the key's whole description, which lac-verify
rebuilds from `ak` and the template lacd makes the key from, so an answer
also says that the key is one the TPM made and cannot let out, and that
signs only what the TPM produced. With a verified EK, a valid attestation
and a valid activation together say that a TPM its maker certified signed
the quote.

The signing key is the same every time on the same TPM, so a receiver that
remembers which `ak` it has activated need not do it again. lacd answers a
challenge at most once a second, together with `attest`. `-ENOKEY` means the
challenge is for a kind of EK lacd does not make, and `-EKEYREJECTED` that
the TPM refused it: it was made for another TPM or another key.

### The event log

The register values say what the machine booted only to someone who knows
what values to expect. The TPM event log says how they came about: each
thing the firmware and the boot loader measured, with its digest, in order.
A game fetches it from lacd in pieces and passes them on:

```c
long n = lac_event_log(NULL, offset, reply, sizeof(reply));
```

`offset` is 0 at first; each reply carries a piece of the log and says where
it starts and how long the whole log is, and the next call starts where the
piece ends. `lac eventlog` prints every piece. The receiver hands all of them
to lac-verify together with the attestation:

```sh
lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] --event-log <pieces> < attestation
```

```json
{"valid":true,"ak":"04c4…",…,"boot":{"events":52,"mismatched":0,"replayed":[0,1,2,3,4,5,6,7,8,9,14],"unexplained":[10,11],
 "secure_boot":true,"pk":["x509:…"],"kek":[…],"db":[…],"dbx":[…],
 "authorities":[{"variable":"db","key":"x509:…"},{"variable":"Shim","key":"x509:…"},{"variable":"MokList","key":"x509:…"}],
 "boot_applications":[{"digest":"…","claimed_path":"\\EFI\\fedora\\shimx64.efi"},…],
 "kernel_cmdline":"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-… root=… ro","shim_variables":{"MokList":"…","MokListX":"…"}}}
```

The log is not signed. lac-verify extends each register with the log's
digests in turn; a register whose result is the quoted value is in
`replayed`, and every digest the log has for it is one that was measured. A
register that comes out differently is in `unexplained`, and nothing is read
from it. A register the log does not touch and that still has its starting
value is in neither.

From registers that replayed, lac-verify reads:

| Field | From | Meaning |
|---|---|---|
| `secure_boot` | register 7 | Whether Secure Boot was on, as the firmware measured it; `null` if the log does not say |
| `pk`, `kek`, `db`, `dbx` | register 7 | The Secure Boot keys and hashes as measured, written as in the platform record; `null` if not measured |
| `authorities` | register 7 | Each key that vouched for something loaded at boot, and where it was found: `db`, `Shim` for the key built into shim, `MokList` for one the machine's owner enrolled. Data that is not a certificate is `data:<SHA-256>` |
| `boot_applications` | register 4 | Each program the firmware started, by the Authenticode digest it was measured by |
| `kernel_cmdline` | register 8 | The kernel command line, as GRUB measures it |
| `shim_variables` | register 14 | The digests of the variables shim measures there, by name |

`authorities` is what answers whether the kernel was signed by a key the
owner enrolled: a Microsoft key in `db` says little when a `MokList` key is
what vouched for the kernel.

What an event says besides its digest is believed only where the digest is a
digest of it, as for the Secure Boot variables and the command line. An event
whose data does not match its digest is left out and counted in
`mismatched`. A program's `claimed_path` is not part of what was measured;
the log can say anything there, and only the digest is evidence.

A log that cannot be put together or read leaves the attestation valid, with
`"boot":{"problem":"…"}`. Which values are acceptable is, as for the
registers, for the receiver to decide.

### On the wire

Each request is one packet on a `SOCK_SEQPACKET` unix socket, and so is the
reply:

| Request | Reply |
|---|---|
| `register` | `ok <session id>` |
| `report <after> <nonce>` | The records, statement and signature, one per line |
| `attest <nonce>` | An attestation record on one line |
| `eventlog <offset>` | A piece of the TPM event log on one line |
| `activate <challenge>` | The TPM's answer to the challenge, on one line |

Any of them can be answered with `error <reason>` instead. A nonce is 1 to 64
lower-case hex digits.

## Output

lacd prints one JSON object per line.

| `type` | When | Notable fields |
|---|---|---|
| `platform` | At startup | See below |
| `key` | At startup | `key`: the key this run of lacd signs reports with |
| `existing_bpf_prog` | At startup, once for each eBPF program already loaded | `id`, `prog_type`, `name`, `uid`, `loaded_boot_ns` |
| `existing_bpf_progs` | At startup, after those | `listed`, `count` |
| `ready` | Hooks attached and socket open | `programs`, `socket` |
| `session` | lacd started, or a game registered | `session`, `tgid`, `uid`, `role` (`lacd` or `game`) |
| `event` | The kernel side saw something | `seq`, `kind`, and the fields of that kind |
| `actor` | A process first did something from the list below | `exe`, `sha256`, `ancestors` |
| `mapping` | A file is newly mapped as executable in a game process | `path`, `sha256`, `deleted`, `memory_backed` |
| `anon_exec` | A game process's executable memory without a file changed | `regions`, `bytes`, `writable_regions` |
| `module` | After a `module_load` event | `name`, `path`, `sha256` |
| `kernel_state` | The taint flags, the lockdown mode or the IOMMU groups changed | `tainted`, `lockdown`, `iommu` |
| `heartbeat` | At startup and at every interval | See below |
| `mismatch` | Two lists of the same thing keep disagreeing | `check`, `problem`, and `tgid` or `name` |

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
| `module_free` | A kernel module was removed | `name`, `actor_*` |
| `bpf_prog` | An eBPF program was loaded | `prog_type`, `attach_type`, `name`, `actor_*` |
| `kernel_access` | A process opened a way into kernel or physical memory | `access`, `actor_*` |
| `connect` | A process from outside a session connected to a unix socket that a process of the session listens on | `session`, `listener_tgid`, `actor_session`, `actor_*` |

In an `access_check`, `actor_session` is 0 unless the actor is itself part of
a registered game; when it equals `session`, the game is touching its own
processes. An `attach` is reported every time. A `read` is what every tool
that lists processes does to every process, again and again, so it is
reported once for each pair of processes.

A `connect` is reported once for each connecting process and session. There
is nothing wrong with a connection as such. It is reported because it is how
one process gets another to act for it: any program that joins a game's Wine
session can ask Wine's server to read and write the game's memory, and what
lac then sees is the server, which belongs to the game, doing so.

An `actor` record follows the first attach-level `access_check` by a process,
and its first `perf`, `module_load`, `bpf_prog`, `kernel_access` or `connect`
event.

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

### Heartbeats

```json
{"type":"heartbeat","count":6,"uptime_ns":5072843346,"last_seq":42,"dropped":0,
 "hooks_checked":5,"hooks_silent":[],"links_checked":15,"links_lost":[],
 "processes_checked":true,"modules_checked":true,"mismatches":0}
```

| Field | Meaning |
|---|---|
| `count` | Goes up by one each time; a missing number means a missing record |
| `last_seq` | `seq` of the last event lacd printed, so events cut off the end show |
| `dropped` | Events the kernel side could not queue, since lacd started |
| `hooks_silent` | Hooks that did not notice lacd setting them off |
| `links_lost` | Programs that are no longer attached the way lacd attached them |
| `processes_checked`, `modules_checked` | False if lacd could not get the lists to compare |
| `mismatches` | `mismatch` records printed so far |

Before each heartbeat lacd does something harmless that must reach a hook,
such as mapping a page nothing can use, and asks the kernel side whether its
program ran. Five of the fifteen hooks can be set off this way:
`ptrace_access_check`, `mmap_file`, `file_mprotect`, `perf_event_alloc` and
`bpf_prog_load`. The rest would need a process to be started or a module to
be loaded, and are only covered by `links_lost`.

### Mismatches

Which processes and modules exist is something any user can read, so lacd
does not report it. It reports when what users can read does not match what
the kernel side sees:

| `check` | `problem` | Meaning |
|---|---|---|
| `process` | `not_in_proc` | The kernel side lists a process that `/proc` does not; `reachable` says whether `/proc/<tgid>` can still be opened by number |
| `process` | `not_in_kernel_list` | `/proc` lists a process that the kernel side does not |
| `module` | `not_in_proc_modules` | A module under `/sys/module` has no line in `/proc/modules` |
| `module` | `not_in_sysfs` | The other way round |
| `module` | `loaded_but_unlisted` | lac saw the module loaded and never removed, and neither lists it |

The lists cannot be read at one instant, so a disagreement is only reported
once it has been found at two heartbeats in a row. Each one is reported once.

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
| `groups` | How many of the kernel's IOMMU groups have each domain type: `DMA` and `DMA-FQ` translate, `identity` is passthrough (the device reaches all of memory), `blocked` reaches nothing, `unknown` belongs to a virtual machine |
| `passthrough` | The devices in `identity` groups, with their PCI vendor:device ID and class; `id` and `class` are `null` for a device that is not PCI |
| `dma_protection` | Whether the kernel keeps Thunderbolt and USB4 devices from DMA until they are approved; `null` without such ports |

Root can switch a group whose devices have no driver to passthrough while the
machine runs, so a change shows up as a `kernel_state` record. So does a
device plugged in later, since it gets a group of its own.

A field is `null` when the machine does not expose it. Each key is
`x509:<SHA-256 of the certificate>`, or `sha256:<hash>` for one specific
allowed binary.

Nothing in this record is proof. It is read on the machine being judged, so
it is only as trustworthy as that machine. An attestation is what a receiver
can check it against: the TPM's registers reflect the Secure Boot state and
the keys in `db` and `mok` whatever the machine claims here. lacd
reports the facts and leaves the verdict to the receiver, which needs its own
list of acceptable keys: a Microsoft root in `db` says little if `mok` also
holds a key the owner enrolled.

## SELinux

On a machine that uses SELinux, nothing has to be done: a service the policy
knows nothing about runs unconfined on Fedora, and lacd works that way.

`packaging/selinux/` holds a policy module that gives lacd a domain of its
own instead, `lacd_t`, and its socket a label of its own, so that policy can
say who may talk to it:

```sh
make selinux-check
sudo semodule -i build/lac.pp
sudo restorecon -v /usr/local/bin/lacd
sudo systemctl restart lacd
```

`sudo semodule -r lac` takes the module out of the policy again; `make
uninstall` only removes the file.

`make selinux-check` builds the module and links it with the machine's own
policy into a file, the way `semodule -i` would link it into the system, to
show that it fits. That loads nothing and needs no privileges.

The domain is permissive: what the module's rules do not allow is logged and
allowed all the same. The tests run lacd in the domain, with the machine's
policy and the module loaded in the guest, and lacd did its work without
needing anything outside the rules; but the guest's files have no labels, so
the rules about files have never been put to the test, and neither has being
started by systemd on a machine where SELinux refuses things. Look at
`ausearch -m avc -c lacd` on a real machine before taking `permissive` out
of the module.

SELinux is asked before lac's kernel side is. What SELinux refuses a process,
lac never hears of. The same goes for lacd's test of its own hooks, which has
to get past SELinux to reach them; the module's rules allow what the test
does.

## Known limits

- None of this has been tried with a real game under Proton or Wine. What the
  tests run is the Steam Linux Runtime container, with a stand-in for the
  game inside it, and a stand-in for Wine's server. Steam installed as a
  Flatpak has not been tried at all; there, `lac` and lacd's socket both
  have to be made visible to the sandbox first.
- A `connect` is reported for sockets that started listening when their
  process was already in a session, which under `lac run` is all of them. It
  covers stream and sequenced-packet unix sockets, not datagram sockets, and
  no other way processes have of asking things of each other.
- A Wine server that was already running when the game was started through
  `lac run` is not part of the session. What it does to the game is then
  reported as access from outside, and connections to it are not reported.
- The SELinux module has not been used where SELinux refuses things; see
  above.
- There is no distribution package. One would need the Odin compiler to be
  packaged first.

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
  only in `tainted_modules`, and only if they carry a taint flag, and are
  compared between `/proc/modules` and `/sys/module` only.
- The checks lacd runs on itself and on the lists run on the machine being
  judged. They catch lists that were made to disagree and hooks that stopped
  working; whoever controls the kernel can make everything agree.
  Heartbeats are in every report, so a receiver can see them stop, but only
  if it looks.
- A `mismatch` takes two heartbeats to be reported, so 20 seconds by default.
- lacd's signing key is in its memory. Root on the machine can read it there;
  doing so is an access to session 1 and is reported, by a lacd that is still
  honest.
- Activation with an EK of the low range (`L-1`, `L-2`) uses the
  endorsement hierarchy's password, which is empty unless the machine's
  owner set one. If they did, lacd answers `error tpm failed`; a high-range
  EK (`H-3`), where the TPM has one, does not need it.
- A verified EK and a valid activation show that a real TPM signed the
  quote, not that the machine was not tampered with: what the registers say
  about the boot is still for the receiver to judge, and some TPMs have had
  flaws that let their keys be taken out of them.
- The EK certificate identifies the machine's TPM, and so the machine, to
  every receiver of an attestation, the same way every time.
- Whether an EK certificate was revoked is not checked.
- Some makers' chains cannot be checked, and such a TPM fails with
  `unsupported signature algorithm`: certificates signed with SHA-1 (older
  Infineon and Nuvoton ones) or with P-521 keys (some Infineon, NationZ and
  Nuvoton ones). Seven of the collection's certificates are not strict DER,
  and are left out of the roots. Of its 334 intermediate authorities, 260
  chain to a root lac knows.
- The roots are as of the last `tools/update-ek-roots`; a maker's new
  authority is unknown until then.
- lac-verify checks one reply at a time and keeps nothing; remembering keys
  and chain values, issuing nonces and noticing that heartbeats stopped is up
  to the receiver.
- Records about the machine go to every registered game, so a game learns
  which modules and eBPF programs were loaded and which programs touched
  lacd-reported interfaces, though nothing about other games' sessions.
- Asking the TPM blocks lacd for as long as the TPM takes, which on real
  hardware can be a noticeable fraction of a second.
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
- `iommu` says what the kernel set up. A device can claim to be something
  else, and firmware can let a device reach memory before the kernel sets up
  the IOMMU; neither shows here.
- Only the first `MokListRT` variable is read; shim splits very long lists
  across several.
- The event log is the firmware's. What systemd measures after boot, into
  registers 11 to 15 on machines that use it, is not in it, so those
  registers show as `unexplained`; so does register 10 where the kernel
  measures files.
- The kernel command line is read only as GRUB measures it. systemd-boot and
  unified kernel images measure it elsewhere, and it is then `null`.
