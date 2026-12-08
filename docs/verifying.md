# Verifying evidence

This is for whoever receives what a game fetches from lacd, typically the
game's server. The game's side is in [game-integration.md](game-integration.md).

`lac-verify` checks one reply at a time. What has to be remembered from one
reply to the next, such as keys, chain values, the nonces handed out and
when the last heartbeat came, it keeps in a file of its own if the receiver
names one ([keeping state](#keeping-state)); otherwise that is up to the
receiver. It checks signatures and that everything matches; it does not
judge. What counts as cheating is the receiver's decision.

## Reports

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
text: the records, one per line (see [records.md](records.md)), then two
lines from lacd:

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
`--key` and `--chain` the next time, or has lac-verify keep them with
[`--state`](#keeping-state). That is what makes a later reply have to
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
{"valid":true,"session":3,"first":1,"last":80,"latest":80,"lost":0,"continuous":true,"key":"e104…","chain":"bdd6…","unmet":["iommu"]}
```

| Requirement | Met when |
|---|---|
| `iommu` | The machine has an IOMMU, every group of devices it has is translated (`DMA` or `DMA-FQ`), blocked or managed by a virtual machine, and none is in passthrough. |
| `heartbeat` | lacd's heartbeats keep coming; needs [`--state`](#keeping-state), where it is described. |

A requirement is unmet if any record in the reply says otherwise, which
includes a `kernel_state` record from while the receiver was not asking, or if
the reply starts at the beginning of the log and nothing in it says either
way. A later reply that says nothing new leaves it met; the receiver has seen
the state in the earlier ones.

These are self-reported, like the platform record they read. They are one
reading of the records, for receivers that want it: some machines put a
device in passthrough on their own, often an integrated graphics chip, and a
receiver that accepts that reads the `iommu` object itself.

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

## The TPM's maker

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
lac-verify report --state <file> [--require iommu,heartbeat] < reply
```

The file holds what the flags would otherwise carry from one call to the
next: lacd's key, the game's session, the last record and chain value, what
the records said about the IOMMU, the last heartbeat, what the last
attestation said, and the nonces and challenges handed out. One file
follows one game on one machine; a receiver that checks many players keeps
one for each. lac-verify makes the file if there is none, readable by its
owner only. A call holds an exclusive lock on it (`flock`), so calls on the
same file take turns, and replaces it, by writing `<file>.tmp` and renaming
it, only if the input was valid. A file that cannot be read, locked or
replaced is exit status 2.

With a state:

- A report or attestation must answer a nonce that `nonce` handed out for
  this file, not more than 10 minutes before, and not answered before.
  Otherwise it is invalid: `nonce not issued`, `nonce expired` or `nonce
  already used`. The file keeps the 64 newest. `--nonce` may still be given,
  and the reply must then answer it.
- `--after`, `--key` and `--chain` are not needed. If given, they must say
  what the state says. A reply that does not continue the last one is
  invalid, as without a state.
- A reply signed with another key is from a lacd that was restarted. The
  game has had to register again, and asks from 0; that reply is valid, and
  its verdict says so, with both keys:
  `"restarted":{"previous_key":"e104…","key":"9a3c…"}`. A reply from the new
  key that does not start at 0 is invalid with `lacd restarted, ask from 0`,
  and names both keys as well. A new session with the same key (the game
  registered again) is followed the same way and named `"new_session"`.
- The verdict says what the heartbeats seen so far show:

  ```json
  "heartbeat":{"count":42,"interval_s":10,"gap":0,"longest_ms":10003,"seconds_since":4}
  ```

  | Field | Meaning |
  |---|---|
  | `count` | The last heartbeat seen from this run of lacd; `null` if none |
  | `interval_s` | How often lacd says it sends one |
  | `gap` | Heartbeats missing since the one seen before this reply, because their records were lost |
  | `longest_ms` | The longest time between two heartbeats seen one after the other, on lacd's clock, per heartbeat between them; `null` with fewer than two |
  | `seconds_since` | How long ago the last one was seen, on the receiver's clock |

- `--require heartbeat`, which needs a state, is unmet if no heartbeat of
  this run of lacd has been seen, lacd did not say its interval, the last
  one was seen more than two intervals ago, or two came more than two
  intervals apart. A lacd that was paused or held up shows here. One that
  stopped answers nothing at all; the game then cannot fetch a report, which
  the receiver notices by itself.
- `--require iommu` remembers what the last record about the IOMMU said: a
  later reply that says nothing new is unmet if that was.
- `attest --state` takes the report key from the state, so a report must have
  been checked first, and the TPM key from the first attestation. The verdict
  adds `"activated"`, whether this TPM key has answered a challenge made with
  this state, and, after the first, `"previous"`: the `reset_count`,
  `restart_count` and EK `certificate` and `verified` of the attestation
  before.
- `challenge --state` makes the challenge for the state's TPM key and the EK
  checked last, keeps the answer in the file and prints only
  `{"challenge":"…"}`. `activation --state < reply` checks lacd's reply
  against the challenges outstanding (the 8 newest, for 10 minutes) and
  prints `{"valid":true,"ak":"04c4…"}`. An answer counts once.

## The event log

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
