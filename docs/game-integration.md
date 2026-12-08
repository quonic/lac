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
into lacd is reported the same way. Games are numbered from 2. At most 32
sessions exist at a time; a game and everything it starts is one.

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

## Fetching evidence

Each call takes a buffer the size of `LAC_REPLY_MAX` and returns text for the
game to pass on unchanged. The receiver supplies the nonce or challenge.

| Call | Gives | Details |
|---|---|---|
| `lac_report(NULL, after, nonce, reply, size)` | The records about this session and the machine, signed by lacd | [Reports](verifying.md#reports) |
| `lac_attest(NULL, nonce, reply, size)` | The TPM vouching for lacd's signing key | [Attestation](verifying.md#attestation) |
| `lac_activate(NULL, challenge, reply, size)` | Proof the signing TPM is the one its maker certified | [Activation](verifying.md#activation) |
| `lac_event_log(NULL, offset, reply, size)` | A piece of the TPM event log, to learn what the machine booted | [The event log](verifying.md#the-event-log) |

Only reports are needed; the rest are for a receiver that wants to know the
machine's TPM and boot.

## On the wire

The client is a thin wrapper over a socket, and any language can speak to
lacd directly. Each request is one packet on a `SOCK_SEQPACKET` unix socket,
and so is the reply:

| Request | Reply |
|---|---|
| `register` | `ok <session id>` |
| `report <after> <nonce>` | The records, statement and signature, one per line |
| `attest <nonce>` | An attestation record on one line |
| `eventlog <offset>` | A piece of the TPM event log on one line |
| `activate <challenge>` | The TPM's answer to the challenge, on one line |

Any of them can be answered with `error <reason>` instead. A nonce is 1 to 64
lower-case hex digits.
