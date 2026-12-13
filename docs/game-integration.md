# Integrating a game

A game does two things with LAC: it registers itself with lacd, and it
fetches signed evidence from lacd and passes it to whoever judges it,
typically its own server. That receiver checks the evidence as described in
[verifying.md](verifying.md).

## Registering

A game registers with one call from `client/lac_client.h`:

```c
uint64_t session;
int err = lac_register(NULL, &session);
```

The kernel tells lacd which process is on the other end of the socket, so a
process can only register itself. Registration covers the process, its
threads, and every process it starts afterwards, until they exit.

lacd registers itself as session 1 when it starts, so that a process reaching
into lacd is reported the same way. Games are numbered from 2.

### How many sessions there can be

A game and everything it starts is one session, and a session lasts until
the last of its processes exits. Any local process may register, so lacd
keeps at most 64 sessions at a time, and at most 8 of them for any one user.
lacd's own session does not count.

A session counts against the user who owns the registering process. For a
process in lacd's own user namespace, which is the usual case, that is the
user it ran as when it connected. A process in a user namespace below lacd's
counts against the user who owns that namespace: the user who made it, or,
for namespaces nested inside each other, the user who made the outermost
one. In a namespace of their own, as `newuidmap` makes one, a user has as
many uids as `/etc/subuid` gives them, often 65536, and all of them are that
one user here. So:

- A game in Flatpak, `bwrap`, rootless Podman or the Steam Linux Runtime
  (pressure-vessel) counts against the user who started it.
- A process in a user namespace that root made, such as a service with
  systemd's `PrivateUsers=` or a container root started with a user
  namespace of its own (Podman's `--userns`, Docker's `userns-remap`),
  counts against root, whatever uid it has inside. All of them together
  have root's 8. A container root started without one is in lacd's user
  namespace, and its processes count against the uids they run as.
- Root is a user like the others here.

lacd finds the owner by looking at the process's user namespaces, which it
needs the same permission for as reading the process's memory maps. If it
cannot, because the process has exited or lacd may not look at it, it
refuses the registration with `cannot identify caller` rather than count it
against anyone else.

Past either limit, lacd refuses to register a new session, and nothing makes
room: it does not end another session to make one, since that would throw
away a game's evidence. `lac_register()` returns `-EDQUOT` if the user
already has 8 sessions and `-EUSERS` if lacd has 64; `lac run` says
`not registered: too many sessions for this user` or `not registered: too
many sessions`, and then starts the game unregistered, or with `--require`
exits with status 125.

The limit per user keeps one user from stopping other users' games from
registering. It does not keep a process from blocking games of its own
user, for example a cheat that the player runs, by starting 8 sessions that
stay alive; such a process could as well kill the game. Nor does it stop eight
users acting together from taking all 64.

So a refusal is not something a server can tell apart from a cheat at work,
and a game that is refused has no reports to send. **A server must treat a
game that sends no reports as one that failed the check**, whatever the game
says the reason was, not as one that passed by default. The player can free
sessions by ending the processes that hold them; `journalctl -u lacd -o cat`
lists every `session` record with its process and user.

### What a game learns

A registered game can fetch the records about its own session and about the
machine, as listed in [Who receives what](records.md#who-receives-what). The
records about the machine tell it which kernel modules and eBPF programs are
loaded, when performance probes or ways into kernel memory are opened, and
which programs did these things, with their paths and hashes. It does not get
what happens to other games, nor who reached into them.

Everything lacd sends to any game is also in the journal, so the user can
see what was sent:

```sh
journalctl -u lacd -o cat
```

With `NULL` for the path, the client looks for lacd where the environment
variable `LAC_SOCKET` says, or else at `/run/lac/lacd.sock`.

`make install` puts the header in `/usr/local/include` and a static library,
`liblac_client.a`, in `/usr/local/lib`. The client is MPL-2.0: changes to
its own files must be published, but the game keeps its own license.

## Games that cannot register themselves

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

- If lacd cannot be reached, or refuses to register it (see
  [How many sessions there can be](#how-many-sessions-there-can-be)),
  `lac run` says so and starts the command all the same; the game finds out
  when it asks for a report. With `--require` it exits with status 125
  instead.
- If a Wine server of the same user is running, `lac run` first waits up to
  four seconds for it to exit, since the game's Wine processes would use it
  and it is not in the session. Wine keeps its server for three seconds after
  the last Wine process of a prefix exits, so one left over from the last
  launch is gone by then. If it stays, `lac run` says so and starts the
  command; the game's connection to it is reported as `connect_out`.
- `lac report <after> <nonce>`, `lac attest <nonce>`, `lac eventlog`,
  `lac certificates` and `lac activate <challenge>` print exactly what
  `lac_report()`, `lac_attest()`, `lac_event_log_of()`,
  `lac_certificates()` and `lac_activate()` return (`lac eventlog` every
  piece of every event log lacd hands out, one per line, or of one with
  `lac eventlog firmware|systemd|ima`; `lac certificates` every piece of
  every list of certificates, or of one with
  `lac certificates chain|supplied|supplied_chain`), for a process of the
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

## Under Wine and Proton

Where Wine and a MinGW cross compiler are installed, `make vm-test` starts a
Windows program, `tests/fixtures/wingame.c`, under Wine through `lac run`.
It checks that Wine's loader, Wine's server and the program are in the
session; that the program's `.exe` and Wine's libraries have `mapping`
records with hashes; and that the program, by running the Linux `lac`, gets
a report that verifies. What that shows about a game under Wine:

- A Windows program starts `lac` with `CreateProcess`, by its path on the
  drive Wine maps to the machine's files, such as `Z:\opt\game\lac`, with
  standard output going to a file it opened. Wine runs `lac` as a Linux
  process, with Wine's Linux environment, not the program's Windows one.
- Wine returns no process handle for a Linux process, so the program cannot
  wait for `lac` to exit. It can read the file until the report's last line,
  the `signature` record, is there.
- Wine maps a program or DLL from its file only if the file has its sections
  at whole pages (4096 bytes), as Wine's own DLLs do. Most games' files have
  them at 512 bytes, the linkers' default, and Wine copies those into memory
  instead: they appear as `anon_exec`, without a `mapping` record or a hash.
  A game that wants its files hashed links them with
  `-Wl,--file-alignment,4096` (MinGW) or `/FILEALIGN:4096` (MSVC).

No real game has been run under Proton yet; [real-game.md](real-game.md) is
the checklist for doing so.

## Steam as a Flatpak

Steam installed from Flathub, `com.valvesoftware.Steam`, runs in a Flatpak
sandbox, which has the Flatpak runtime's `/usr` and a `/run` of its own:
neither `/usr/local/bin/lac` nor `/run/lac/lacd.sock` is in it. Both can be
made visible, but that is not enough for most games; see
[what it covers](#what-it-covers).

### The socket

Let the Steam Flatpak see lacd's socket, read-only:

```sh
flatpak override --user --filesystem=/run/lac:ro com.valvesoftware.Steam
```

Flatpak accepts this: of the paths under `/run`, it keeps only
`/run/flatpak` and `/run/host` to itself. `/run/lac` has to exist when Steam
starts, and lacd's unit makes it when lacd starts and removes it when lacd
stops, so start lacd before Steam, and restart Steam whenever lacd has
restarted.
`flatpak override --user --nofilesystem=/run/lac com.valvesoftware.Steam`
takes the permission away again.

### lac

Either copy `lac` into Steam's own directory, which the sandbox shows at the
same path, and name it by its full path in the launch options:

```sh
cp /usr/local/bin/lac ~/.var/app/com.valvesoftware.Steam/lac
```

```
/home/<you>/.var/app/com.valvesoftware.Steam/lac run %command%
```

The copy has to be made again after each update of `lac`. Or the game ships
`lac`, as for the Steam Linux Runtime above, and the launch options name the
game's copy by its full path in the Steam library.

### A Flatpak extension

An extension cannot do this. Flatpak mounts an extension's own files,
read-only, at the place the app set aside for it, and takes the app's
permissions from the app and from overrides, not from its extensions. A
symbolic link in an extension would point into the sandbox's `/run`, where
the socket is not. Only the override above, or the Steam Flatpak itself
asking for `/run/lac`, shows the socket.

### What it covers

Under Flatpak, the Steam Linux Runtime does not start the game itself:
pressure-vessel asks `flatpak-portal`, a service outside the sandbox, to
start it in a new sandbox, and waits for it. The game is then a child of
`flatpak-portal`, not of `lac`, and is not in the session `lac run`
registered. `PRESSURE_VESSEL_FILESYSTEMS_RO` does nothing there either: the
new sandbox shows what Flatpak lets Steam see, so with the override it shows
the socket.

- A game Steam starts directly, without the Steam Linux Runtime, is covered
  by `lac run %command%`, as above.
- A game in the Steam Linux Runtime, which includes every game under Proton,
  is not. A native game there can register itself from inside: with the
  client library, or by starting through its own copy of `lac run`. It
  reaches lacd through the override.
- A Windows game under Proton has no process of its own above Wine to do
  that, so under the Steam Flatpak it is not covered.

This comes from Flatpak's and pressure-vessel's source, and `make vm-test`
acts it out with bwrap and a stand-in for `flatpak-portal`; it has not been
tried with the Steam Flatpak itself.

## Fetching evidence

Each call takes a buffer the size of `LAC_REPLY_MAX`, which holds any reply
lacd sends, and returns text for the game to pass on unchanged. The receiver
supplies the nonce or challenge.

| Call | Gives | Details |
|---|---|---|
| `lac_report(NULL, after, nonce, reply, size)` | The records about this session and the machine, signed by lacd | [Reports](verifying.md#reports) |
| `lac_attest(NULL, nonce, reply, size)` | The TPM vouching for lacd's signing key | [Attestation](verifying.md#attestation) |
| `lac_activate(NULL, challenge, reply, size)` | Proof the signing TPM is the one its maker certified | [Activation](verifying.md#activation) |
| `lac_event_log(NULL, offset, reply, size)` | A piece of the firmware's TPM event log, to learn what the machine booted | [The event log](verifying.md#the-event-log) |
| `lac_event_log_of(NULL, log, offset, reply, size)` | The same for `log`: `"firmware"`, or `"systemd"` or `"ima"`, the logs of what was measured after boot | [The event log](verifying.md#the-event-log) |
| `lac_certificates(NULL, list, offset, reply, size)` | A piece of a list of certificates the TPM's EK is checked against that is not in the attestation: `"chain"` (the TPM's), `"supplied"` or `"supplied_chain"` (the machine's) | [Certificates sent apart](verifying.md#certificates-sent-apart) |

Only reports are needed; the rest are for a receiver that wants to know the
machine's TPM and boot. A receiver that checks the TPM's EK certificate
wants the certificates too: fetch every piece of each of the three lists
right after the attestation, as with the event logs, and pass them all on.
`lac certificates` does that and prints them, one per line; an empty list
is one piece. lacd reads the machine's lists again at every attestation, so
a list can change between two of its pieces: every piece of a list must
name the same `size` and `sha256`, and if one does not, fetch the list again
from offset 0. `lac certificates` does this; a game that calls
`lac_certificates()` itself has to.

## On the wire

The client is a thin wrapper over a socket, and any language can speak to
lacd directly. Each request is one packet on a `SOCK_SEQPACKET` unix socket,
and so is the reply:

| Request | Reply |
|---|---|
| `register` | `ok <session id>` |
| `report <after> <nonce>` | The records, statement and signature, one per line |
| `attest <nonce>` | An attestation record on one line |
| `eventlog [<log>] <offset>` | A piece of an event log on one line: `firmware` (if not named), `systemd` or `ima` |
| `certificates <list> <offset>` | A piece of a list of certificates on one line: `chain`, `supplied` or `supplied_chain` |
| `activate <challenge>` | The TPM's answer to the challenge, on one line |

Any of them can be answered with `error <reason>` instead. A nonce is 1 to 64
lower-case hex digits. The reasons, and what `lac_client` returns for each:

| Reason | Returned | Means |
|---|---|---|
| `not registered` | `-EPERM` | The asking process is in no session |
| `too many sessions` | `-EUSERS` | lacd already has as many as it allows (64); see [How many sessions there can be](#how-many-sessions-there-can-be) |
| `too many sessions for this user` | `-EDQUOT` | The user who owns the asking process already has as many as one user may (8) |
| `cannot identify caller` | `-EPROTO` | lacd could not tell which process asked, or which user owns it; see [How many sessions there can be](#how-many-sessions-there-can-be) |
| `bad request`, `no such record` | `-EINVAL` | The request was malformed or asked past the end |
| `busy` | `-EBUSY` | The TPM was asked less than a second ago, or is still busy with another request, or (for `certificates`) lacd has not read the list yet, just after it starts |
| `no tpm` | `-ENODEV` | The machine has no usable TPM |
| `tpm failed` | `-EIO` | The TPM did not do what it was asked |
| `no event log` | `-ENOENT` | The machine has no such event log, or lacd has not read it yet |
| `withheld` | `-EACCES` | The machine's owner did not let lacd hand out IMA's log (`--ima-log`) |
| `too large` | `-EFBIG` | The log grew larger than lacd keeps |
| `unknown ek` | `-ENOKEY` | The challenge is for a kind of EK lacd does not make |
| `refused` | `-EKEYREJECTED` | The TPM refused the challenge: it is for another TPM or another key |
| `endorsement auth required` | `-EACCES` | The TPM wants its endorsement hierarchy's password, which the machine's owner set and did not give lacd; see [installing.md](installing.md#a-tpm-whose-endorsement-hierarchy-has-a-password) |
