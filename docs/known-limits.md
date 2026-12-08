# Known limits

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
  [installing.md](installing.md#selinux).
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
  chain to a root LAC knows.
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
  kernel refuses most of these operations before LAC is asked, and a refused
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
- Registers 10, 11 and 15 replay only with IMA's and systemd's logs. IMA's
  is handed out only where the machine's owner allows it, and up to 16 MiB;
  otherwise register 10 is `unexplained` wherever IMA measures anything (it
  always measures `boot_aggregate`). IMA's log in the oldest template,
  `ima`, is not read. What else measures into registers 12 to 14 after
  boot, and systemd's NV-index registers, is not covered. systemd's log has
  been checked against systemd 259's `systemd-pcrextend` in the VM tests,
  not against a machine that booted a unified kernel image.
- lacd reads what systemd and IMA added to their logs at every attestation,
  and IMA's whole log when it starts, on its only thread; a large IMA log
  adds to the time it is busy.
- A kernel command line that a boot stage measures only as a digest (a
  unified kernel image's built-in one, and the one Linux's EFI stub
  measures) is reported only if it matches `/proc/cmdline`, which it does
  not where the kernel adds to it itself. A unified kernel image's is read
  from register 11, which replays only with systemd's log where systemd
  measures into it after boot. The forms these are measured in were taken
  from systemd's and Linux's sources and test logs built to match, not from
  real machines' logs.
