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

- If lacd cannot be reached, `lac run` says so and starts the command all the
  same; the game finds out when it asks for a report. With `--require` it
  exits with status 125 instead.
- If a Wine server of the same user is running, `lac run` first waits up to
  four seconds for it to exit, since the game's Wine processes would use it
  and it is not in the session. Wine keeps its server for three seconds after
  the last Wine process of a prefix exits, so one left over from the last
  launch is gone by then. If it stays, `lac run` says so and starts the
  command; the game's connection to it is reported as `connect_out`.
- `lac report <after> <nonce>`, `lac attest <nonce>`, `lac eventlog` and
  `lac activate <challenge>` print exactly what `lac_report()`,
  `lac_attest()`, `lac_event_log_of()` and `lac_activate()` return
  (`lac eventlog` every piece of every event log lacd hands out, one per
  line, or of one with `lac eventlog firmware|systemd|ima`), for a process
  of the session to run and pass on. Wine starts Linux programs as well as Windows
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

## Fetching evidence

Each call takes a buffer the size of `LAC_REPLY_MAX` and returns text for the
game to pass on unchanged. The receiver supplies the nonce or challenge.

| Call | Gives | Details |
|---|---|---|
| `lac_report(NULL, after, nonce, reply, size)` | The records about this session and the machine, signed by lacd | [Reports](verifying.md#reports) |
| `lac_attest(NULL, nonce, reply, size)` | The TPM vouching for lacd's signing key | [Attestation](verifying.md#attestation) |
| `lac_activate(NULL, challenge, reply, size)` | Proof the signing TPM is the one its maker certified | [Activation](verifying.md#activation) |
| `lac_event_log(NULL, offset, reply, size)` | A piece of the firmware's TPM event log, to learn what the machine booted | [The event log](verifying.md#the-event-log) |
| `lac_event_log_of(NULL, log, offset, reply, size)` | The same for `log`: `"firmware"`, or `"systemd"` or `"ima"`, the logs of what was measured after boot | [The event log](verifying.md#the-event-log) |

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
| `eventlog [<log>] <offset>` | A piece of an event log on one line: `firmware` (if not named), `systemd` or `ima` |
| `activate <challenge>` | The TPM's answer to the challenge, on one line |

Any of them can be answered with `error <reason>` instead. A nonce is 1 to 64
lower-case hex digits. The reasons, and what `lac_client` returns for each:

| Reason | Returned | Means |
|---|---|---|
| `not registered` | `-EPERM` | The asking process is in no session |
| `too many sessions` | `-EUSERS` | lacd already has as many as it allows |
| `bad request`, `no such record` | `-EINVAL` | The request was malformed or asked past the end |
| `busy` | `-EBUSY` | The TPM was asked less than a second ago, or is still busy with another request |
| `no tpm` | `-ENODEV` | The machine has no usable TPM |
| `tpm failed` | `-EIO` | The TPM did not do what it was asked |
| `no event log` | `-ENOENT` | The machine has no such event log, or lacd has not read it yet |
| `withheld` | `-EACCES` | The machine's owner did not let lacd hand out IMA's log (`--ima-log`) |
| `too large` | `-EFBIG` | The log grew larger than lacd keeps |
| `unknown ek` | `-ENOKEY` | The challenge is for a kind of EK lacd does not make |
| `refused` | `-EKEYREJECTED` | The TPM refused the challenge: it is for another TPM or another key |
| `endorsement auth required` | `-EACCES` | The TPM wants its endorsement hierarchy's password, which the machine's owner set and did not give lacd; see [installing.md](installing.md#a-tpm-whose-endorsement-hierarchy-has-a-password) |
