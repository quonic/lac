# Verifying evidence

This is for whoever receives what a game fetches from lacd, typically the
game's server. The game's side is in [game-integration.md](game-integration.md).

`lac-verify` checks one reply at a time and keeps nothing; remembering keys
and chain values, issuing nonces and noticing that heartbeats stopped is up
to the receiver. It checks signatures and that everything matches; it does
not judge. What counts as cheating is the receiver's decision.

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

The attestation also carries the kernel command line as the machine says
it is (`/proc/cmdline`), which nothing vouches for, and how large each event
log was when the quote was made; see [the event log](#the-event-log) for
where they are used.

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
