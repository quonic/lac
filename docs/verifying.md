# Verifying evidence

This is for whoever receives what a game fetches from lacd, typically the
game's server. The game's side is in [game-integration.md](game-integration.md).

`lac-verify` checks one reply at a time. What has to be remembered from one
reply to the next, such as keys, chain values, the nonces handed out and
when the last heartbeat came, it keeps in a file of its own if the receiver
names one ([keeping state](#keeping-state)); otherwise that is up to the
receiver. It checks signatures and that everything matches; it does not
judge. What counts as cheating is the receiver's decision.

What it prints is described in JSON Schema (draft 2020-12) in
[schema/](schema/): `verdict-report.schema.json`, `verdict-attest.schema.json`,
`verdict-challenge.schema.json`, `verdict-activation.schema.json`,
`verdict-nonce.schema.json` and `verdict-ek-url.schema.json` for what each
command prints, `state.schema.json` for the state file, and
[record.schema.json](schema/record.schema.json) for the records a valid
report's verdict is followed by. This page says what they mean. The VM tests
check everything lac-verify prints in them against the schemas, and nothing
checks this page, so where the two disagree about which fields there are or
what values they take, the schemas are right. Verdicts have no version: the
schemas describe the lac-verify built from the same source, which the
receiver runs itself. The state file has one (`"version"`), and lac-verify
refuses a file of another (see [keeping state](#keeping-state)). As for
records, the schemas leave verdicts open to fields they do not list, so that
a receiver accepts what a later lac-verify adds.

## Reports

lacd keeps a log for each session: the records about that session, and the
records about the machine, including those from before the game registered.
Records about other games are not in it, nor the `actor` records of the
processes that reached into them; [Who receives
what](records.md#who-receives-what) lists which records go where. The game fetches the log in pieces
and passes each piece on:

```c
char reply[LAC_REPLY_MAX];
long n = lac_report(NULL, after, nonce, reply, sizeof(reply));
```

`after` is the number of the last record the receiver already has, 0 at the
start. `nonce` comes from the receiver and is new each time. The reply is
text: the records, one per line (see [records.md](records.md)), then two
lines from lacd:

```json
{"type":"statement","version":2,"session":3,"after":74,"first":75,"last":80,"latest":80,"uptime_ns":845021337912,"prev_chain":"172f…","chain":"bdd6…","nonce":"55fe…","key":"e104…"}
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
{"valid":true,"session":3,"first":75,"last":80,"latest":80,"lost":0,"continuous":true,"checkpoint":false,"key":"e104…","chain":"bdd6…","uptime_ns":845021337912}
```

The receiver keeps `last`, `key` and `chain` and passes them as `--after`,
`--key` and `--chain` the next time, or has lac-verify keep them with
[`--state`](#keeping-state). That is what makes a later reply have to
continue the earlier one. It asks again while `last` is below `latest`.

- `lost` counts records lacd no longer had. A session's log holds the newest
  1 MiB; a game that fetches too rarely loses the oldest, and the receiver
  sees how many.
- `continuous` is false when the reply could not be tied to the previous one
  or to the start of the log: records were lost, or no `--chain` was given.
- The key is made when lacd starts and exists only in its memory (the `key`
  record says `"in_tpm":false`). A new key means lacd was restarted, and
  every game has to register again.
- `checkpoint` is true when the records reached a checkpoint from an
  attestation and agreed with it; see [below](#the-checkpoint).
- `uptime_ns` is lacd's clock when it built the reply: nanoseconds since lacd
  started, the clock its [heartbeats](records.md#heartbeats) give their
  `uptime_ns` on. It is signed with the rest, so the time from the last
  heartbeat to the reply can be told from the reply alone, whenever the
  receiver gets it. The clock does not count time the machine was suspended.
- A statement of version 1, from a lacd older than `uptime_ns`, is invalid
  with `unsupported version`; lac-verify checks only the version lacd sends
  now, so the two are updated together. A version 2 statement without
  `uptime_ns`, or with one that is not above 0, is invalid with
  `malformed`.
- Every record must carry a [record version](records.md#the-format-and-its-version)
  that this lac-verify knows; today that is only 1. A reply that holds a
  record of any other version, a record without `version` or with one
  that is not an integer, or a line that is not a JSON object, is invalid
  as a whole, even though its signature is good: lac-verify cannot tell
  what such a record means, and does not pass on the others without it.
  The problem names the record by its number in the log (as `first` and
  `last` count) and, if it has one, its `type`:
  `record 12 (heartbeat) has version 2, which this lac-verify does not
  know`, `record 12 (heartbeat) has a version this lac-verify does not
  know` (for a number too large to state), `record 12 (heartbeat) has no
  version`, `record 12 (heartbeat) has a version that is not an integer`,
  or `record 12 is not a JSON object`. With `--state` the state is left as
  it was. So a receiver upgrades lac-verify before its players run a lacd
  with a newer record version; that is why the version changes only when
  a change would make an older receiver misread a record.

A valid report says the records are what the holder of that key recorded,
complete and in order. It does not say who holds the key.

## Requirements

A receiver that wants lac-verify to read the records as well can name what
the machine must show:

```sh
lac-verify report --nonce <nonce> --after <after> ... --require iommu < reply
```

The verdict then lists the requirements this reply shows unmet, and the exit
status is 3 if there are any. The reply is still valid, and `last`, `key` and
`chain` are still the ones to pass next time.

```json
{"valid":true,"session":3,"first":1,"last":80,"latest":80,"lost":0,"continuous":true,"checkpoint":false,"key":"e104…","chain":"bdd6…","uptime_ns":845021337912,"unmet":["iommu"]}
```

| Requirement | Met when |
|---|---|
| `iommu` | The machine has an IOMMU, every group of devices it has is translated (`DMA` or `DMA-FQ`), blocked or managed by a virtual machine, and none is in passthrough. |
| `heartbeat` | lacd's heartbeats keep coming; needs [`--state`](#keeping-state), where it is described. |
| `no-drops` | No heartbeat in the reply counts an event dropped since lacd started, or says lacd could not read the count (`"dropped":null`). With [`--state`](#keeping-state), only drops counted since the last heartbeat seen. See [dropped events](#dropped-events). |

A requirement is unmet if any record in the reply says otherwise, which
includes a `kernel_state` record from while the receiver was not asking, or if
the reply starts at the beginning of the log and nothing in it says either
way. A later reply that says nothing new leaves it met; the receiver has seen
the state in the earlier ones. `no-drops` differs: a reply without a heartbeat
leaves it met even from the beginning, since the next heartbeat counts every
drop since lacd started.

These are self-reported, like the platform record they read. They are one
reading of the records, for receivers that want it: some machines put a
device in passthrough on their own, often an integrated graphics chip, and a
receiver that accepts that reads the `iommu` object itself.

An attestation takes requirements of its own, about the registers it
covers; see [requiring registers](#requiring-registers).

### Dropped events

When events come faster than lacd takes them, for long enough to fill the
kernel side's 1 MiB buffer, the kernel side drops the ones that do not fit
and counts them. Every [heartbeat](records.md#heartbeats) gives that count,
`dropped`, since lacd started; `null` if lacd could not read it. lacd does
nothing else about a drop: what was dropped is not sent again, and what
lacd only looks at after an event, such as a snapshot of a process's
address space after it maps something, is not looked at for an event that was
dropped. So a `dropped` above 0 means monitoring was incomplete from some
time before that heartbeat: the records do not show everything that
happened, and nothing says what is missing. It does not say who caused the
drops; whatever came in that many events is in the records, as far as it
was not dropped.

A gap in `seq` means the same in the journal, which has every event. A
report does not: it leaves out the events about other games, so its `seq`
numbers have gaps anyway. A receiver goes by `dropped`.

`--require no-drops` reads `dropped` for the receiver. Without a state, a
reply with a heartbeat that counts any drop is unmet, and since every
heartbeat counts from lacd's start, so is every later one with a heartbeat,
until lacd is restarted. With a state, only the reply whose heartbeats count
more than the last one seen before it is unmet, and the first reply of a run
of lacd if its heartbeats count any. A new session of the same run (the game
registered again) does not start the count again: drops counted before it
began are not new. A reply without a heartbeat says
nothing about drops and leaves it met. A drop shows at the first heartbeat
after it, so up to one interval late, in the reply that carries that
heartbeat; a heartbeat lost in between does not hide it.

## Attestation

A valid report does not say who holds the key. For that, the receiver can
have the machine's TPM vouch for the key:

```c
long n = lac_attest(NULL, nonce, reply, sizeof(reply));
```

```sh
lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] < reply
```

```json
{"valid":true,"session":3,"last":80,"chain":"bdd6…","ak":"04c4…","reset_count":1,"restart_count":0,"firmware_version":"2024…",
 "pcrs":{"0":"e21b…","1":"4ad4…"},"ek":{"verified":true,"template":"L-1",…}}
```

The TPM signs a quote of its platform configuration registers, which the
firmware, boot loader and kernel extend with what they load, together with a
hash of lacd's key, the nonce and a [checkpoint](#the-checkpoint) of the
game's log. `ak` is the TPM's signing key; it is the
same every time on the same TPM, so the receiver remembers it per machine and
passes it as `--ak` from then on.

A valid attestation says: a machine holding this TPM key booted into the state
these register values describe, and after the nonce was issued something on
it asked the TPM to vouch for this report key. It does not say that the
something was lacd. That follows only if the boot state is one in which
nothing else could have asked, and judging that from the register values is
the receiver's job, as is deciding which states it accepts. lac-verify checks
the signatures and that everything matches; it does not judge.

Nor does lac-verify judge which registers the quote covers. A valid
attestation may cover any subset of the registers, even none, and `pcrs`
then holds only those. lacd quotes every register the TPM has, but the TPM
signs whatever selection it is asked for, and root on the machine can ask it
with lacd's key. A quote over register 23 alone, or over nothing, is as
valid as lacd's. A receiver that relies on some registers checks that they
are in `pcrs`, or has lac-verify check it ([below](#requiring-registers)).
`"valid":true` alone does not say that the boot was attested.

The attestation also carries the kernel command line as the machine says
it is (`/proc/cmdline`), which nothing vouches for, and how large each event
log was when the quote was made; see [the event log](#the-event-log) for
where they are used.

lacd asks the TPM at most once a second. The attestation record is version 7
(version 6 carried the certificates now [sent apart](#certificates-sent-apart),
5 had no EK certificates kept outside the TPM, 4 no sizes of the logs
either, 3 no command line either, and 2 no checkpoint either); lac-verify
takes only that version and answers others with `unsupported version`.

An attestation always fits in `LAC_REPLY_MAX`: what in it varies in size is
limited to three EKs, each with a public area of at most 512 bytes and a
certificate of at most 8192, a kernel command line of at most 4096 bytes,
and a quote of at most 512. lacd sends no command line that is longer (the
record then has an empty one), and leaves out an EK or certificate that is
larger.

### Requiring registers

A receiver can name registers the attestation must cover, and registers the
[event log](#the-event-log) must explain:

```sh
lac-verify attest --nonce <nonce> --key <key> ... --require pcrs=0-7,14 < attestation
lac-verify attest --nonce <nonce> --key <key> ... --event-log <pieces> --require replayed=0-7 < attestation
```

| Requirement | Met when |
|---|---|
| `pcrs` | The quote covers each of the registers. |
| `replayed` | The event log replays each of them to its quoted value (it is in `boot`'s `replayed`), so the quote covers it too. Needs `--event-log`. |

The registers are numbers from 0 to 23 and ranges (`0-7`), separated by
commas; a number or range belongs to the requirement before it, so
`--require pcrs=0-7,14,replayed=4` asks for registers 0 to 7 and 14 to be
covered and register 4 replayed. A requirement named without `=` stands for
registers 0 to 7, which the firmware and the boot loader measure into before
the kernel runs: `--require pcrs,replayed`. The report requirements
(`iommu`, `heartbeat`, `no-drops`) are not taken here, nor these for a report.

As for reports, the verdict then lists the requirements this attestation
leaves unmet, and the exit status is 3 if there are any. The attestation is
still valid, and with [`--state`](#keeping-state) it is kept as usual.

```json
{"valid":true,"session":3,"last":80,…,"boot":{…,"replayed":[0,1,2,3,4,5,6,7,8,9,14],…},"unmet":["replayed"]}
```

A log that cannot be read replays nothing, so it leaves `replayed` unmet,
as does a register no log touches. These say only that the registers are
there, or that the log explains them; which values are acceptable is still
the receiver's to judge.

### The checkpoint

lacd's signing key is in its memory, where root on the machine can read it
(an access to lacd's session, which lacd reports, if it is still honest). A
copy of the key signs whatever its holder likes, elsewhere and for as long
as the receiver accepts the key. The checkpoint limits what it can sign that
the receiver believes: each attestation also covers where the asking game's
log stood when the game asked for the attestation, `session`, `last` (the
number of its newest record) and `chain` (the chain value after that
record); records added while the TPM is busy with it come after it. Records up
to that point have to chain to the value the TPM signed; a copied key can
make up only records after the last attestation the receiver saw.

The receiver fetches reports until `last` reaches `latest`, then asks for an
attestation, and keeps its `last` and `chain`. Records are only ever added,
so the checkpoint is at or after the last record the receiver has. On the
next report it passes them on:

```sh
lac-verify report --nonce <nonce> --after <after> --key <key> --chain <chain> \
    --checkpoint <attested last>:<attested chain> < reply
```

A report whose records reach the checkpoint has to agree with it, or it is
not valid (`records do not match the attested checkpoint`); one that agrees
says `"checkpoint":true`. One that stops short says `"checkpoint":false`,
and the receiver passes the checkpoint again next time. Attesting more often
narrows the stretch a copied key could forge, at the cost of a TPM quote
each time.

The checkpoint vouches for the log only as far as the attestation vouches
for lacd. Root that can read lacd's memory can usually also ask the TPM for
quotes itself, with whatever checkpoint it likes; what stops that is the
same as for the rest of the attestation: a boot state in which nothing but
lacd could have asked, which is for the receiver to judge from the register
values. What the checkpoint stops is a key copied and used where this TPM
cannot be asked, such as on another machine.

## The TPM's maker

A software TPM quotes as well as a chip does. What tells them apart is the
endorsement key (EK): a key the TPM makes from a seed burned in at the
factory, and for which the maker issued a certificate, usually kept in the
TPM. lacd has the TPM make its EKs from the TCG's standard templates when it
starts, reads the certificates the TPM holds for them, and puts both in every
attestation. Further certificates, of their chain and from the machine, it
sends [apart](#certificates-sent-apart). lac-verify checks that a
certificate is for one of those keys and chains to a TPM maker's root:

```sh
lac-verify attest … [--certificates <file>] [--ek-roots <directory>] [--ek-roots-add <directory>]
                   [--ek-cert <file>] [--ek-chain <file or directory>] [--crl <file or directory>] < attestation
```

```json
"ek":{"verified":true,"template":"L-1","certificate":"x509:9f2c…","certificate_from":"tpm","manufacturer":"id:49465800","model":"…","version":"…",
      "issuer":"CN=Infineon OPTIGA(TM) RSA Manufacturing CA …","issuer_matched_by":"name","root":"CN=Infineon OPTIGA(TM) RSA Root CA,…","roots_as_of":"2026-11-17",
      "revocation":"good","not_before":"…","not_after":"…","public":"0001000b…","id":"spki:5c1e…"}
```

| Field | Meaning |
|---|---|
| `verified` | The certificate is for the TPM's EK, chains to a known root, and is not revoked |
| `problem` | Why not: `no endorsement key`, `no certificate`, `certificate not readable`, `malformed endorsement key`, `key does not match`, `unknown issuer`, `unsupported signature algorithm`, `bad signature`, `unhandled critical extension`, `revoked` |
| `template` | Which TCG template the key was made from: `L-1` (RSA 2048), `L-2` (ECC P-256), `H-3` (ECC P-384) |
| `certificate` | `x509:` and the SHA-256 of the certificate; it names the file, not the TPM ([below](#remembering-a-tpm)) |
| `certificate_from` | Where it came from: `tpm`, `supplied` (kept by the machine outside the TPM; see [below](#certificates-from-elsewhere)) or `receiver` (`--ek-cert`) |
| `manufacturer`, `model`, `version` | What the certificate says the TPM is, as the TCG's attributes write it |
| `issuer`, `root` | The authority that issued the certificate, and the root it chains to |
| `issuer_matched_by` | Where the chain verified, how the certificate's issuer was found: `name`, or `key_id` for a certificate the TPM holds (see below) |
| `roots_as_of` | The date of the collection the built-in roots come from; absent with `--ek-roots` |
| `certificates_problem` | Why the certificates given with `--certificates` were not used: `malformed`, `unsupported version`, `too large`, `pieces missing or out of order`, `pieces of different lists`, `does not match its digest`; absent if they were, or none were given |
| `certificates_given` | Which lists the file given with `--certificates` held pieces of, such as `["chain","supplied"]`, or `[]` if it held none; absent without `--certificates`, or where `certificates_problem` is set. A list the machine has nothing in is still one piece, so a list missing here was not passed on: the machine may well have certificates in it |
| `weak` | `sha1` if the chain verified only by accepting a signature made with SHA-1, or a revocation list signed with SHA-1 was relied on; absent otherwise |
| `revocation` | Where the chain verified: `revoked`, `good` or `unknown`; see below |
| `not_before`, `not_after` | The certificate's validity |
| `public` | The EK's public area, as the TPM gives it |
| `id` | `spki:` and the SHA-256 of the EK's public key; what to remember or ban the TPM by ([below](#remembering-a-tpm)) |

What could be read is said even when the check fails, so that `issuer` names
an authority missing from the roots. A failed check leaves the attestation
valid; whether to accept a TPM without a verified EK is for the receiver to
decide.

The chain is made of the built-in authorities (and those of `--ek-roots-add`
or `--ek-roots`), the certificates of its chain the TPM holds, which lacd
reads along with the EK certificates and sends [apart](#certificates-sent-apart),
and those from the machine or the receiver ([below](#certificates-from-elsewhere)). Its dates are checked like this:

- The EK certificate is checked as of its own `not_before`. It is a maker's
  statement about a key it made, which does not stop being true when an
  authority above it expires.
- Each authority above it, the root too, must be valid either as of the EK
  certificate's `not_before` or now; each is judged by itself, so a chain
  can have both kinds. EK certificates outlive the authorities that issued
  them, and a TPM is not less genuine when they expire; and an authority a
  TPM holds may have been certified again after the TPM was made, so that
  it starts after the EK certificate.

Everything else about the chain is checked as RFC 5280 has it: each
signature, that each issuer is an authority allowed to sign certificates,
path lengths, and critical extensions. Each certificate's issuer is found by
name, with one exception. Where no certificate at all has the name the EK
certificate gives as its issuer, a certificate the TPM holds (never a
built-in or added one) is taken as its issuer if its subject key identifier
is the EK certificate's authority key identifier and its key verifies the EK
certificate's signature. The chain above it is found by name, as always,
and must have no name constraints. The verdict then says
`"issuer_matched_by":"key_id"`, where it otherwise says `"name"`. This is
for AMD Pluton TPMs: their firmware authority was certified again under a
new name ("PLUTON Firmware SVN07" for "SVN04", say) with the same key, and
the TPM holds the new certificate, while its EK certificates still give the
old name.

Some makers' older authorities sign with SHA-1, and some sign on the P-521
curve; core:crypto/x509 checks neither, so for those chains lac-verify walks
the chain itself by the same rules (evidence/chain.odin). A chain that holds
only because a SHA-1 signature was accepted says `"weak":"sha1"`: SHA-1 is
broken for collisions, though forging such a certificate would have taken a
collision against the maker's authority at the time it signed. A receiver
that does not want that can refuse it. P-521 is not weak and is not flagged.

Makers withdraw EK certificates, and the authorities below their roots, in
certificate revocation lists (CRLs), which they publish at the addresses in
their certificates. lac-verify fetches nothing, so the receiver fetches them
and passes them with `--crl`: a file of CRLs, DER one after another or PEM,
or a directory of such files. lac-verify then looks up every certificate of
the chain but the root:

- `revoked`: a CRL lists one of them. `verified` is then false and `problem`
  `revoked`. A revocation counts whatever its date and however old the CRL
  is: the maker has withdrawn what the certificate said.
- `good`: each of them is valid now, and for each, a CRL from its issuer is
  current (its `thisUpdate` has passed and its `nextUpdate` has not) and does
  not list it. A certificate that has expired is never `good`, since
  authorities drop expired certificates from their CRLs; nor is a CRL with
  no planned next update (`nextUpdate` 99991231235959Z) current.
- `unknown`: otherwise, as always without `--crl`. `verified` is not changed.

A CRL counts only if its signature checks with the key of the certificate's
issuer, whose certificate, if it says what its key may be used for, allows
signing CRLs, and if it names that issuer as the certificate does. For an
issuer found by key identifier, that is the name the EK certificate gives,
not the one in the certificate the TPM holds. A CRL with
a critical extension lac-verify does not know is not used: that rules out
delta CRLs, indirect CRLs and CRLs that cover only part of what an
authority issued. If such a CRL is signed by the issuer and lists the
certificate, the answer is `unknown`, not `good` (and not `revoked`, since a
delta CRL can list a certificate to take it off the list). How fresh the answer is depends on how fresh the CRLs
are, which is the receiver's to keep.

Every file given with `--crl`, and every file in a directory given with
it, must be readable as revocation lists: DER lists one after another with
nothing after the last, or PEM with at least one `X509 CRL` block, each list
strict DER. An empty file is not, nor is a list cut short or a certificate.
If one file is not readable, lac-verify checks nothing and gives no verdict,
whatever the attestation, valid or not: the lists are read before the
attestation is looked at. It prints, on standard error only,

```
lac-verify: not a revocation list lac-verify can read: <file>
```

or `lac-verify: cannot read <file>` for a file it cannot open, and exits
with status 2. With [`--state`](#keeping-state) the state is not changed,
so the nonce is not used up and the same reply can be checked again. The
same holds for every file the other flags of `attest` name (`--event-log`,
`--certificates`, `--ek-roots`, `--ek-roots-add`, `--ek-cert`,
`--ek-chain`): each is read first, and one lac-verify cannot read, or a
directory with a certificate it cannot read, is status 2 before any
verdict. What an event log, the pieces of `--certificates` or an
`--ek-cert` file say is judged later, in the verdict. This
is on purpose: a verdict made without a list the receiver gave would say
less than it asked for without saying so.

So one list that cannot be read, from one maker, stops the checks of every
attestation, whatever its TPM's maker, until the receiver acts: it takes
that file out of `--crl`, or fetches it again from the address in the
issuer's certificate and replaces it, and checks the attestation again.
Makers do publish certificates that are not strict DER, so this can happen
to a list fetched unchanged. A receiver that fetches lists by itself can
check a new one before it replaces the old one, by running lac-verify with
it, without `--state`, on any attestation, even an old one whose nonce was
used, and looking for status 2. With `--state`, a list that can be read and
an attestation that is valid would use up the attestation's nonce.
While a list is left out, revocation is `unknown` for the certificates its
issuer issued, never `good`.

The roots are those of the TPM makers in the collection Microsoft publishes
for Windows (`TrustedTpm.cab`), plus AMD roots and intermediates the
collection leaves out, built into lac-verify from
`ekroots/`. `tools/update-ek-roots` fetches them again; `ekroots/MANIFEST`
lists each certificate and where it came from, the intermediates that do not
chain to a root and why, and the certificates of the collection that are
left out and why. A job run once a month proposes a refresh when Microsoft's
collection changed, and one is made before each release
([building.md](building.md#refreshing-the-ek-roots)); a receiver has the new
roots once it builds lac-verify again, and `roots_as_of` says how old the
ones it has are. A TPM whose authority is newer than them fails with
`unknown issuer`, and the receiver can add that authority meanwhile:
`--ek-roots-add` checks against the certificates in a directory as well as
the built-in ones, and `--ek-roots` against those in a directory instead.
Both read DER or PEM, and take those that issued themselves as roots. Some
firmware TPMs keep no certificate; their makers hand it out online, and
the machine or the receiver can fetch it; see below. lac-verify fetches
nothing itself.

### Remembering a TPM

A receiver that remembers a TPM, to ban it say, does so by `ek.id`: `spki:`
and the SHA-256 of the EK's public key as a DER SubjectPublicKeyInfo. It is
made from the key alone, so it is the same whether the certificate came from
the TPM, the machine or the receiver, or there was none, and it is what
openssl makes from a certificate that names its key `rsaEncryption` or
`id-ecPublicKey`, as EK certificates do (one that names an RSA key
`id-RSAES-OAEP` fails the check with `key does not match`):

```sh
openssl x509 -in ek.der -inform DER -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum
```

It names the TPM that signed the quote only where the attestation's EK is
proven twice over:

- `ek.verified` is true: a maker certified a TPM with that key. Otherwise
  the key can be one a program made up, and a new one costs nothing.
- An [activation](#activation) made for this attestation's `ak` and this
  same EK (`ek.public`) was answered. The machine sends its EKs, and their
  certificates, unsigned, and neither is secret: a machine can send another
  TPM's EK and certificate with a quote from its own TPM, and the verdict
  then says `"verified":true` with that other TPM's `id`. Only an
  activation shows that the TPM that signed the quote holds the EK.

So a receiver bans or remembers a TPM by `ek.id` only from a verdict with
`"valid":true` and `"ek":{"verified":true,…}`, and, with
[`--state`](#keeping-state), `"activated":true`; without a state, after
`lac-verify activation` with this verdict's `ak` and `ek.public` as `--ak`
and `--ek` said `"valid":true` (see [Activation](#activation)), or after
one it remembers whose `ak` and `ek.public` are both this verdict's. Banning by
an `id` without the activation would ban whichever TPM the machine named,
perhaps another player's.

`ek.certificate` names the certificate that was checked, not the TPM, and is
not for this. The machine sends the certificate, and where it is signed with
ECDSA, as many makers' are, anyone holding it can replace the `s` of its
signature with n − s (n being the order of the curve) without the maker's
key: a different file, with a different name, that verifies against the
same authority just the same. A TPM can also have more than one certificate
for the same key, one it holds and one its maker hands out, say. Nor is
`public` itself the name: what it says besides the key, such as the key's
attributes and policy, is not checked against the certificate, so the
machine can change it.

A TPM has an EK for each template (`L-1`, `L-2`, `H-3`), each with its own
`id`, and the verdict names the one whose certificate it checked. The
machine sends its EKs unsigned and can leave some out, so that another one
is checked. A receiver that bans a TPM bans every `id` it has seen from it;
until it has seen them all, the TPM can come back once for each EK it has a
certificate for.

### Certificates sent apart

Besides the EK certificates, a TPM can hold further certificates of their
chain, in up to 256 NV indices, and the machine can keep EK certificates and
their chain outside the TPM ([below](#certificates-from-elsewhere)). There
can be more of them than fit in one reply, so lacd sends them apart from the
attestation, in three lists, each in pieces as an [event log](#the-event-log)
is:

| List | What it holds |
|---|---|
| `chain` | The certificates in the TPM's chain indices (`0x01c00100` to `0x01c001ff`), in index order |
| `supplied` | EK certificates the machine keeps (`/var/lib/lac/ek`) |
| `supplied_chain` | Further certificates of their chain the machine keeps (`/var/lib/lac/ek/chain`) |

```c
long n = lac_certificates(NULL, "chain", offset, reply, sizeof(reply));
```

```json
{"type":"certificates","version":1,"list":"chain","offset":0,"size":4123,"sha256":"…","data":"3082…"}
```

As for the event logs, `offset` is 0 at first; each reply carries a piece of
the list, DER certificates one after another, in hex, and says where it
starts and how large the whole list is, and the next call starts where the
piece ends. A list with nothing in it is one piece of `size` 0. The game
fetches every piece of each list right after the attestation
(`lac certificates` does, and prints them one per line) and passes them on;
the receiver hands them, in one file, to lac-verify with `--certificates`.
lacd reads the TPM's when it starts, and the machine's at every attestation,
and serves what it read for the latest one. Each piece names the size and
SHA-256 of the whole list, so a list that changed while it was fetched, or a
piece changed or left out, is noticed: the check is then made without any of
them, and the verdict's `ek` says why as `certificates_problem`. Otherwise
`ek` names the lists there were pieces of as `certificates_given`, so that a
check that fails for want of a certificate on a firmware TPM can be told
apart: the machine has none (`supplied` is given, and empty), or the game
did not pass them on (`supplied` is not given).

If the game asks for a list before lacd has read it, just after lacd
starts, lacd answers `busy`; the game waits a second and asks again.
`lac certificates` fetches a list again from the start if it changes
between two pieces (its `size` or `sha256` differ), at most three times,
and prints it only once all its pieces are of one list; if it keeps
changing, it says so and exits with status 1. A game that calls
`lac_certificates()` itself does the same check.

Nothing vouches for these certificates, any more than when they were in the
attestation: the quote does not cover them. They count only as the next
section says, so a list that is missing, changed or from another machine can
make the check fail, never make it pass.

### Certificates from elsewhere

An EK certificate proves itself: only the maker's authority can have signed
it, so it does not matter who fetched it or how. What lac-verify checks
does not depend on the machine telling the truth: that the certificate
chains to a root lac-verify was given, that it is for the EK in the
attestation (`key does not match` otherwise), and, with
[activation](#activation), that the TPM that signed the quote holds that
EK. A certificate for another TPM fails the second check, or, sent with
that TPM's EK, the third.

So the certificates can come from anywhere:

- **From the TPM.** lacd reads those the TPM holds, as the TCG has makers
  keep them, with any further certificates of their chain, which it sends
  [apart](#certificates-sent-apart).
- **From the machine.** Firmware TPMs (AMD's and Intel's, built into the
  processor) mostly hold none. `lac-ek-fetch` fetches the EK certificate
  from the TPM's maker, with the certificates of the chain above it, into
  `/var/lib/lac/ek`, and lacd sends them [apart](#certificates-sent-apart)
  from the attestation (`certificate_from` `supplied`); see
  [installing.md](installing.md#ek-certificates-for-firmware-tpms).
- **From the receiver.** `--ek-cert` passes an EK certificate the receiver
  fetched, and `--ek-chain` further certificates of its chain, in a file or
  directory, DER or PEM. With `--ek-cert`, it is the only EK certificate
  tried. `lac-verify ek-url` says where the makers have them; see
  [below](#fetching-an-ek-certificate).

The certificates of the chain from the machine or from `--ek-chain` count
only as links between the EK certificate and a root, found by name: one
that issued itself is left out, and none is ever a root. Only a root makes
a chain trusted, and roots come from the bundle, `--ek-roots-add` or
`--ek-roots`, which the receiver chooses. Nor can any of them be the EK
certificate's issuer by key identifier, as a certificate the TPM holds can
(above).

### Fetching an EK certificate

AMD and Intel hand out their firmware TPMs' EK certificates online, at an
address made from the EK's public key, as tpm2-tools'
`tpm2_getekcertificate` makes it. A receiver that would rather not depend on
the machine to fetch it does so itself:

```sh
lac-verify ek-url --ek <ek public>
```

```json
{"amd":"https://ftpm.amd.com/pki/aia/a9f1…","intel":"https://ekop.intel.com/ekcertservice/aowZ…%3D"}
```

with `public` from the verdict's `ek`; one that cannot be read gives
`{"valid":false,"problem":"malformed endorsement key"}` and exit status 1.
The attestation does not say who made the TPM; the other maker's address
finds nothing, so the receiver tries both. What comes back, DER, PEM or Intel's JSON, is passed with `--ek-cert`
as it is. If the certificate's issuer is not among the roots and
intermediates lac-verify has, the certificate says where to fetch it:

```sh
lac-verify ek-url --cert <file>
```

```json
{"issuers":["http://ftpm.amd.com/pki/aia/CC5A…"]}
```

and those go to `--ek-chain`, a certificate at a time up to a root
lac-verify knows. lac-verify still fetches nothing: the receiver chooses
whether and when to ask the maker, and can keep what it fetched by the EK
(the certificate does not change). Asking tells the maker which TPM is
being asked about, and from where.

A verified EK says that a TPM maker made a TPM with this key. That the TPM
that signed the quote is that TPM takes one more round trip.

## Activation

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
lac-verify activation --answer <answer> --ak <ak> --ek <ek public> < reply
```

```json
{"valid":true,"ak":"04c4…","ek":{"public":"0001000b…","id":"spki:9f2e…"}}
```

with the `ak` and `ek.public` of the attestation the receiver is about to
trust. It exits 0 if the reply holds the answer and the answer's challenge
was made for that `ak` and that EK, and names them, with the EK's `id`
as the attestation's verdict gives it.

An activation counts for the `ak` and the `ek.public` the challenge was made
from, both, and for no other EK. The machine sends the EK unsigned with
every attestation; one with the same `ak` and another EK is not activated,
whatever its certificate says, and needs a challenge of its own. lacd's
reply names neither key, only the answer, so lac-verify tells which keys a
challenge was for from the answer: half of it is random, the other half is
made from that half, the `ak` and the EK. With an `ak` or an EK other than
the challenge's, the activation is not valid:

```json
{"valid":false,"problem":"answer is not for this ak and endorsement key"}
```

and it exits 1, as it does with `"problem":"secret does not match"` for a
reply without the answer, `"malformed"` for one that is not an activation,
and `"malformed ak"` or `"malformed endorsement key"` for an `--ak` or `--ek`
it cannot read; `challenge` answers those two the same way. `challenge`
also refuses, with exit status 1, an EK of a kind lacd does not make (`not
an endorsement key lac makes`: not one of the TCG's L-1, L-2 and H-3
templates, or with a cipher other than AES in CFB mode), and says `no
randomness` if it could not make the key it encrypts an ECC EK's challenge
with. `secret of the wrong size` is for an answer that does not fit the
EK's name hash, which cannot happen with the answers lac-verify makes and
the EKs it takes; it is listed for completeness. `--ak` and
`--ek` go together. Without them, lac-verify checks only that the reply
holds the answer and prints `{"valid":true}`;
which keys that was for is then the receiver's to keep with the answer and
compare. An answer from a lac-verify older than this one is not made from
the keys, and with `--ak` and `--ek` is never valid. With
[`--state`](#keeping-state), lac-verify keeps and compares the keys itself.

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
remembers which `ak` and `ek.public` it has activated together, from the
verdict of `activation --ak --ek`, need not do it again while a later
attestation's `ak` and `ek.public` are both the ones it remembers. lacd makes it
under the TPM's endorsement hierarchy, or under the owner hierarchy where
the endorsement hierarchy has a password lacd was not given; if both have
passwords, it makes it under the null hierarchy, which no password locks but
whose secret the TPM replaces at every reboot. Then `ak` is a new key after
every reboot, and is to be activated again. Activation binds the key to the
EK by its name, whatever the hierarchy, so it shows the same thing.

lacd answers a challenge at most once a second, together with `attest`.
`-ENOKEY` means the challenge is for a kind of EK lacd does not make,
`-EKEYREJECTED` that the TPM refused it: it was made for another TPM or
another key, and `-EACCES` (`error endorsement auth required`) that the TPM
wants its endorsement hierarchy's password, which the machine's owner set and
did not give lacd. A low-range EK (`L-1`, `L-2`) always needs that password
to answer; a high-range one (`H-3`) needs it only to be made. Where the
owner set a password and gave lacd none, an attestation carries only the EKs
kept in the TPM at the TCG's handles, which need no password to read, and
otherwise none (`"problem":"no endorsement key"`). How the owner gives lacd
the password is in
[installing.md](installing.md#a-tpm-whose-endorsement-hierarchy-has-a-password).

## Keeping state

```sh
lac-verify nonce --state <file>
```

```json
{"nonce":"5e0b…","after":80}
```

hands out a nonce and says which record the receiver has up to. The receiver
sends both to the game, which asks lacd for the records after `after` with
that nonce, and checks the reply with:

```sh
lac-verify report --state <file> [--require iommu,heartbeat,no-drops] < reply
```

The file holds what the flags would otherwise carry from one call to the
next: lacd's key, the game's session, the last record and chain value, an
attested [checkpoint](#the-checkpoint) not reached yet, what the records said about the IOMMU, the last heartbeat, what the last
attestation said, and the nonces and challenges handed out. One file
follows one game on one machine; a receiver that checks many players keeps
one for each. lac-verify makes the file if there is none, readable by its
owner only. A call holds an exclusive lock on it (`flock`), so calls on the
same file take turns, and replaces it, by writing a new `<file>.tmp` and
renaming it, only if the input was valid; the rename is on disk before the
verdict is printed. Neither is opened through a symbolic link: a `<file>`
that is one is refused, and a `<file>.tmp` left over is removed first. A
file that cannot be read, locked or replaced is exit status 2, and so is one
that a lac-verify of another version wrote (`is not a lac-verify state`):
the file says what version it is, and a new one is needed after an update.

With a state:

- A report or attestation must answer a nonce that `nonce` handed out for
  this file, not more than 10 minutes before, and not answered before.
  Otherwise it is invalid: `nonce not issued`, `nonce expired` or `nonce
  already used`. The file keeps the 64 newest. `--nonce` may still be given,
  and the reply must then answer it.
- `--after`, `--key` and `--chain` are not needed. If given, they must say
  what the state says. A reply that does not continue the last one is
  invalid, as without a state. `--checkpoint` is not taken: the state
  keeps the checkpoint of the attestations checked with it.
- A reply signed with another key is from a lacd that was restarted. The
  game has had to register again, and asks from 0; that reply is valid, and
  its verdict says so, with both keys:
  `"restarted":{"previous_key":"e104…","key":"9a3c…"}`. A reply from the new
  key that does not start at 0 is invalid with `lacd restarted, ask from 0`,
  and names both keys as well. A new session with the same key (the game
  registered again) is followed the same way and named `"new_session"`.
- The verdict says what the heartbeats seen so far show:

  ```json
  "heartbeat":{"count":42,"interval_s":10,"gap":0,"longest_ms":10003,"seconds_since":4,"dropped":0}
  ```

  | Field | Meaning |
  |---|---|
  | `count` | The last heartbeat seen from this run of lacd; `null` if none |
  | `interval_s` | How often lacd says it sends one |
  | `gap` | Heartbeats missing since the one seen before this reply, because their records were lost |
  | `longest_ms` | The longest time between two heartbeats seen one after the other, on lacd's clock, per heartbeat between them; `null` with fewer than two |
  | `seconds_since` | Whole seconds from the last one to when lacd built this reply, both on lacd's clock: the reply's `uptime_ns` less the heartbeat's. `null` if none was seen, or if the reply stops short of `latest`, since a later heartbeat may be in the records not fetched yet |
  | `dropped` | The most events the heartbeats of this run of lacd have counted as dropped, each since lacd started; `null` if none was seen. See [dropped events](#dropped-events) |

- `--require heartbeat`, which needs a state, is unmet if no heartbeat of
  this run of lacd has been seen, lacd did not say its interval, the last
  one came more than two intervals before lacd built the reply, or two came
  more than two intervals apart, all on lacd's clock. The receiver's clock
  plays no part, so how often it asks does not change when a stall shows: a
  heartbeat that stops while lacd still answers is unmet in the first reply
  lacd builds more than two intervals after the last one. A reply that stops
  short of `latest` does not judge the time since the last heartbeat; the
  receiver asks again, and the reply that reaches `latest` does. A player can
  make records faster than the receiver fetches them, without privileges,
  for example by opening the game's memory from another process in a loop,
  which is reported each time; while it
  does, no reply reaches `latest` and the time since the last heartbeat is
  not judged. A receiver must therefore set its own bound on how long it
  goes without a reply that reaches `latest`, and treat passing it as a
  failure. A lacd that
  was paused or held up shows here too, as two heartbeats far apart. One that
  stopped answers nothing at all; the game then cannot fetch a report, which
  the receiver notices by itself. Without a state, the receiver can compare
  a verdict's `uptime_ns` with the last heartbeat's itself.
- `--require iommu` remembers what the last record about the IOMMU said: a
  later reply that says nothing new is unmet if that was.
- `--require no-drops` remembers how many drops the heartbeats counted, and
  is unmet only in a reply whose heartbeats count more, or one whose
  heartbeat could not read the count; see [dropped events](#dropped-events).
- `attest --state` takes the report key from the state, so a report must have
  been checked first (otherwise the attestation is invalid with `no report
  checked yet`), and the TPM key from the first attestation. The verdict
  adds `"activated"`: whether a challenge made with this state, for this TPM
  key and this attestation's EK (`ek.public`), was answered. An attestation
  with the same TPM key and another EK is `"activated":false`, and needs a
  new challenge; so is one checked against a state written by a lac-verify
  that did not keep the EK with an activation. After the first, the verdict
  also adds `"previous"`: the `reset_count`, `restart_count` and EK
  `certificate`, `id` and `verified` of the attestation before; `id` is
  `null` where the state was written by a lac-verify that did not keep it.
  `--event-log`, `--certificates`, `--ek-roots`, `--ek-roots-add`,
  `--ek-cert`, `--ek-chain`, `--crl` and `--require` are taken as without
  a state.
- The attestation's verdict also says what became of its checkpoint, as
  `"checkpoint"`. `"agreed"`: it is of the last record the state has, and
  its chain value is the one the reports gave; if it is not, the
  attestation is invalid with `records do not match the attested
  checkpoint`. `"pending"`: it is of a later record, and the state keeps it;
  the reports after are checked against it as `--checkpoint` would, and it
  is forgotten once one reaches it (the report's `"checkpoint":true`).
  `"unchecked"`: it is of another session, or of a record before the last
  one the state has, whose chain value the state no longer keeps; ask for
  the attestation after the reports are fetched, not before.
- `challenge --state` makes the challenge for the state's TPM key and the EK
  checked last, keeps the answer in the file, with that key and EK, and
  prints only
  `{"challenge":"…"}`. Before an attestation with an EK has been checked
  with the state, it prints `{"valid":false,"problem":"no attestation with
  an endorsement key checked yet"}` and exits 1. `activation --state <
  reply` checks lacd's reply against the challenges outstanding (the 8
  newest, for 10 minutes) and prints `{"valid":true,"ak":"04c4…"}`; with
  none outstanding, it is invalid with `no challenge outstanding`. An answer counts once, and for the
  TPM key and EK its challenge was made for.

## The event log

The register values say what the machine booted only to someone who knows
what values to expect. The event logs say how they came about: each thing
measured, with its digest, in order. There are up to three:

| Log | What is in it | Registers |
|---|---|---|
| `firmware` | What the firmware, the boot loader and the kernel's stub measured before the kernel took over (`/sys/kernel/security/tpm0/binary_bios_measurements`) | 0 to 9, and 11 to 14 on machines that boot a unified kernel image |
| `systemd` | What systemd measured after that: boot phases, the machine ID, file systems, volume keys (`/run/log/systemd/tpm2-measure.log`) | 11, 15 |
| `ima` | The files the kernel's IMA measured, where it has a policy that measures any (`/sys/kernel/security/ima/binary_runtime_measurements`) | 10 |

lacd hands out IMA's log only if the machine's owner allowed it
([installing.md](installing.md#handing-out-imas-log)), since it names every
file measured, for every user. A game fetches each log from lacd in pieces
and passes them on:

```c
long n = lac_event_log_of(NULL, "systemd", offset, reply, sizeof(reply));
```

`offset` is 0 at first; each reply carries a piece of the log and says where
it starts and how long the whole log is, and the next call starts where the
piece ends. `lac_event_log()` is the same for the firmware's log, and
`-ENOENT` means the machine has no such log, `-EACCES` that it is withheld.
`lac eventlog` prints every piece of every log lacd hands out. The receiver
hands all of them, in one file, to lac-verify together with the attestation:

```sh
lac-verify attest --nonce <nonce> --key <key> [--ak <tpm key>] --event-log <pieces> < attestation
```

```json
{"valid":true,"ak":"04c4…",…,"boot":{"events":52,"mismatched":0,"replayed":[0,1,2,3,4,5,6,7,8,9,14],"unexplained":[10,11],
 "secure_boot":true,"pk":["x509:…"],"kek":[…],"db":[…],"dbx":[…],
 "authorities":[{"variable":"db","key":"x509:…"},{"variable":"Shim","key":"x509:…"},{"variable":"MokList","key":"x509:…"}],
 "boot_applications":[{"digest":"…","claimed_path":"\\EFI\\fedora\\shimx64.efi"},…],
 "kernel_cmdline":"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-… root=… ro",
 "kernel_cmdlines":[{"register":8,"source":"grub","text":"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-… root=… ro"},
                    {"register":9,"source":"linux","text":"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-… root=… ro"}],
 "shim_variables":{"MokList":"…","MokListX":"…"},
 "systemd":{"records":6,"used":6,"measurements":[{"register":11,"type":"phase","text":"enter-initrd"},…,
            {"register":15,"type":"machine-id","text":"machine-id:…"},…]},
 "ima":{"problem":"withheld"}}}
```

The logs are not signed. lac-verify extends each register with the
firmware's digests in turn, then with systemd's records for it, then with
IMA's; a register whose result is the quoted value is in `replayed`, and
every digest that went into it is one that was measured. A register that
comes out differently is in `unexplained`, and nothing is read from it. A
register no log touches and that still has its starting value is in
neither.

systemd's and IMA's logs grow while the machine runs. lacd reads them on
right after each quote, and the attestation says how large each was then
(`"logs":{"firmware":{"size":…},"systemd":{"size":…},"ima":{"problem":"withheld"}}`).
lac-verify uses each up to that size, which holds everything the quote
covers: systemd logs a measurement under a lock it holds while it extends
the register, and IMA lists a file before it extends. It can hold a little
more, measured between the quote and the reading, so a register counts as
replayed at the first record after which it comes out as quoted, and the
records after that are left out. lacd only ever adds to what it read of
them, so pieces fetched after a later attestation still serve an earlier
one.

From registers that replayed, lac-verify reads:

| Field | From | Meaning |
|---|---|---|
| `secure_boot` | register 7 | Whether Secure Boot was on, as the firmware measured it; `null` if the log does not say |
| `pk`, `kek`, `db`, `dbx` | register 7 | The Secure Boot keys and hashes as measured, written as in the platform record; `null` if not measured |
| `authorities` | register 7 | Each key that vouched for something loaded at boot, and where it was found: `db`, `Shim` for the key built into shim, `MokList` for one the machine's owner enrolled. Data that is not a certificate is `data:<SHA-256>` |
| `boot_applications` | register 4 | Each program the firmware started, by the Authenticode digest it was measured by |
| `kernel_cmdlines` | registers 8, 9, 11, 12 | Each kernel command line measured, in the order it was, with its register and who measured it; see below |
| `kernel_cmdline` | | The last of them, which is the one the kernel was given; `null` if there is none |
| `shim_variables` | register 14 | The digests of the variables shim measures there, by name |
| `systemd` | registers 11, 15 | From systemd's log: how many records it has (`records`) and how many the quote covers (`used`), and of those, the ones whose digest is of their text: boot phases, `machine-id:<id>`, `file-system:<…>`, each with its register and `type`. A volume key's record is measured with the key and not listed. `null` if no log was given |
| `ima` | register 10 | From IMA's log: how many entries it has, how many the quote covers and how many of those are violations (a file IMA could not measure as it should, such as one open for writing), and each other one's `template`, file `digest` and `path`. `null` if no log was given |

`systemd` and `ima` are `{"problem":"…"}` instead where the log cannot be
used: `withheld`, `none` (the machine has none), `too large` (systemd's is
handed out up to 1 MiB, IMA's up to 16 MiB), `not given` (the attestation
says lacd had it, but no pieces of it came), `shorter than when quoted`, or
why its pieces could not be put together or read.

`authorities` is what answers whether the kernel was signed by a key the
owner enrolled: a Microsoft key in `db` says little when a `MokList` key is
what vouched for the kernel.

Each stage of the boot measures the command line its own way, and some
measure only its digest:

| `source` | Register | What is in the log |
|---|---|---|
| `grub` | 8 | The text, after `kernel_cmdline: `, and its digest |
| `systemd-boot` | 12 (8 in older versions) | The text in UTF-16, and its digest; the options of the entry it started |
| `systemd-stub` | 12 | The same, for the command line a unified kernel image was given by the loader; the stub uses it only when Secure Boot is off or the image has none built in |
| `uki` | 11 | Only the digest of the image's built-in `.cmdline` section |
| `linux` | 9 | Only the digest of the options the kernel's own EFI stub was started with, which is the command line it uses, on kernels recent enough to measure it |

`systemd-boot` and `systemd-stub` share the register and the form; they are
told apart by when, since the stub measures its image's sections into
register 11 before it measures a command line. An add-on's or SMBIOS's extra
command line that the stub appends is measured the same way, and shows up as
an entry of its own.

For the last two, every attestation carries the command line the kernel
says it was booted with (`/proc/cmdline`), and lac-verify reports it only
where one of those digests is of it: as it is or in UTF-16, with or without
a newline or NUL at the end, and with or without the spaces at its end. The
text is then as good as measured. Where nothing matches, as when the kernel
adds to its command line itself (a built-in `CONFIG_CMDLINE` or bootconfig),
nothing is reported for that event.

What an event says besides its digest is believed only where the digest is a
digest of it, as for the Secure Boot variables and the command line. An event
whose data does not match its digest is left out and counted in
`mismatched`; for the command line, that is a `grub`, `systemd-boot` or
`systemd-stub` one. A program's `claimed_path` is not part of what was measured;
the log can say anything there, and only the digest is evidence.

A log that cannot be put together or read leaves the attestation valid, with
`"boot":{"problem":"…"}`. Which values are acceptable is, as for the
registers, for the receiver to decide.
