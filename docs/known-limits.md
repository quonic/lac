# Known limits

- No real game has been run under Proton yet; [real-game.md](real-game.md)
  is how to. The tests run a Windows program of their own under the
  machine's Wine, where Wine is installed, and a stand-in for a game in the
  Steam Linux Runtime container.
- Under the Steam Flatpak, `lac run %command%` does not cover a game in the
  Steam Linux Runtime, which includes every game under Proton: the runtime
  has `flatpak-portal` start the game, outside the session. A native game
  there can register itself; a Windows game cannot. `lac` and lacd's socket
  also have to be made visible to the sandbox first, and none of this has
  been tried with the Steam Flatpak itself. See
  [game-integration.md](game-integration.md#steam-as-a-flatpak).
- Wine maps a Windows program or DLL from its file only if the file has its
  sections at whole pages. Most games' files have them at 512 bytes, the
  linkers' default; Wine copies those into memory, and they appear as
  `anon_exec`, without a `mapping` record or a hash.
- A `connect` covers unix sockets only, and no other way processes have of
  asking things of each other, such as signals, shared memory, or TCP and
  UDP on the loopback address. A datagram socket counts as a game's only if
  the game made it after it registered; one made before, which under
  `lac run` none is, is not covered.
- A Wine server that was already running when the game was started through
  `lac run` is not part of the session. `lac run` waits up to four seconds
  for this user's Wine servers to exit, which a server left over from the
  last launch does three seconds after its last client. One that stays is
  reported through the game's `connect_out` to it, and what it does to the
  game as access from outside.
- lacd keeps at most 64 sessions, and at most 8 of one user. A user is the
  owner of the process: for a process in a user namespace below lacd's, the
  user who owns the outermost such namespace, so the uids a user has in
  namespaces of their own are all that user, and everything in user
  namespaces root made (services with `PrivateUsers=`, containers with a
  user namespace of their own that root started) is root. Sessions end
  only when their processes do, and lacd never ends one to make room, so a
  process that starts 8 sessions and keeps them alive stops its own user's
  games from registering until it exits, and eight users together can stop
  everyone's. A refused game runs without reports (`lac run --require` does
  not start it), so a receiver must treat "no reports" as a failure, never
  as a pass. See
  [game-integration.md](game-integration.md#how-many-sessions-there-can-be).
- There is a package for Fedora only, and it is not yet published in COPR.
  It builds in mock for Fedora 44 and 45. It has been installed only in
  `make vm-test-rpm`'s guest, which runs the host's own Fedora, here 45:
  there, the `fc45` package and the `fc44` one each run lacd as a service,
  pass the service tests, and stop lacd when removed. The `fc44` package
  has not been tried on Fedora 44 itself, and that the scriptlets load the
  SELinux module has not been tested, since they cannot in that guest. See
  [installing.md](installing.md#from-a-package). For other distributions
  there is a tarball of static programs, which nothing updates
  ([installing.md](installing.md#from-a-binary-tarball)).
- The program of a process that attaches and exits before lacd has looked
  at it is found by the path the kernel side recorded. If that file was
  deleted or replaced in the meantime, the `actor` record names it but has
  no hash.
- For a `kernel_access` that the kernel refused, the kernel side has no path
  for the actor's program, so an actor that has exited before lacd looks
  has no program and no hash in its `actor` record.
- lacd reads files to hash them one at a time. While it reads a large one,
  the records naming other files wait, and if 512 files are waiting, the next
  one is not hashed (`"hash_error":"busy"`). Events and heartbeats do not
  wait. They can still be dropped when they come faster than lacd prints
  them for long enough to fill the kernel side's 1 MiB buffer. That shows in
  `dropped`, which a receiver reads as monitoring that was incomplete
  (`lac-verify --require no-drops`); the tests start 40,000 processes in
  about two seconds without a drop. What was dropped is not sent again
  unless it happens again, and lacd does not look again at what it would
  have looked at after a dropped event, such as the memory of a process
  that mapped something; what is reported only once (a process looking at
  a game, connecting to one, and the like) is reported the next time the
  same thing happens.
- A file that was mapped and unmapped again within 50 ms is hashed by the
  path it was mapped from. If it was deleted or replaced in that time, its
  `mapping` record has no hash. An `mprotect` that makes a file mapping
  executable is limited like the others to one event per process per
  second, and one left out of those is only found if it is still mapped
  when lacd looks. Its event names the file but not its path, which Linux
  6.12 does not let that hook read, so if the mapping is gone by then, its
  `mapping` record has no path and no hash.
- Changes to a file that a game has mapped executable are not seen when
  they are made by writing to the block device under the filesystem, by the
  server of a network filesystem or FUSE, or through a writable shared
  mapping made before lacd started. On overlayfs, a write to the file
  underneath, through the directory it lives in rather than through the
  overlay, is not seen either.
- A file remembers 8 sessions that mapped it. Sessions that have ended
  keep their place, so a library that many games have mapped since lacd
  started, such as libc, runs out; lacd then finds the sessions to tell
  among the processes it knows of, which covers the ones whose mapping it
  has seen.
- Events about the kernel start when lacd does, which is in early boot, after
  the initramfs. The modules the initramfs loaded are reported as lacd finds
  them: with the file `modules.dep` names for them now, which a build ID that
  matches ties to the loaded module only as far as "built the same".
- The kernel's list of modules that lacd compares `/proc/modules` and
  `/sys/module` with is read from the same list `/proc/modules` is. A module
  that takes itself off that list is in none of them, and is noticed only if
  lacd saw it loaded or found it at startup.
- If the TPM's driver is a module, it can be loaded after lacd starts. The
  platform record then has `"tpm_version":null`, although attestations work
  once the driver is there.
- The checks lacd runs on itself and on the lists run on the machine being
  judged. They catch lists that were made to disagree and hooks that stopped
  working; whoever controls the kernel can make everything agree.
  Heartbeats are in every report; `lac-verify --state` notices them stop
  (`--require heartbeat`), and a receiver that keeps no state has to look
  itself.
- Root can change the kernel side's maps and programs, and with them what it
  reports: put its own process in `lac_config` as lacd's, for one, so that
  what it does passes for lacd's and is not reported. A process other than
  lacd that gets a descriptor for one of LAC's maps, programs or links, or
  uses one, is reported as a `bpf_access` event, by a kernel side that has
  not been changed yet (see [records](records.md)). Not seen:
  - A descriptor taken while lacd starts, before the hooks that see it are
    attached. LAC's maps can be asked for by their ids from the start of
    the load, and each program from when the kernel has checked it; lacd
    attaches those hooks only once the kernel has checked every program.
    In the tests, in a virtual machine, that took 0.12 seconds on Linux 7.3
    and 0.33 seconds on 6.12; it is longer on a slower or busier machine.
    Each link can be asked for from when it is made, and lacd lists it as
    LAC's once it is attached, tens of microseconds later in the tests. A
    descriptor taken then gets no `open` record. What the process later
    does with it through bpf() is reported as for any descriptor; what it
    does through an eBPF program of its own is not (below).
  - A link taken from where it was pinned in a BPF filesystem. Pinning it
    needs a descriptor for it, and is reported.
  - Using one of LAC's programs or links through a descriptor other than by
    pinning it or asking the kernel about it: running it, attaching it
    elsewhere, making an iterator from it, updating or detaching a link.
  - Which of LAC's maps an eBPF program uses: loading the program is
    reported (`bpf_prog`), but not that a map's descriptor was given to it,
    and not an iterator made over a map's entries.
  - One of LAC's maps put into another map as a value (a map of maps), from
    where an eBPF program can use it. Putting it there changes the other
    map, not LAC's, and needs a descriptor for LAC's map.
  - Mapping one of LAC's maps into memory, on a kernel without the function
    `bpf_map_mmap`, where lacd leaves that hook out and every heartbeat
    names it in `links_left_out`. Of LAC's maps only the ring buffer
    `events` can be mapped. What a process does with a mapping it has is
    not seen either, only that it was made, and a process that got the
    mapping from its parent, by `fork`, is not reported; the parent was.
  - A read or change of a map by a thread that puts a descriptor for it in
    place of another, with `dup2` from a second thread, between the kernel
    side looking at the descriptor and the kernel's own look; done the
    other way round, the record names a map of LAC's that was not the one
    used. Either way the thread needs a descriptor for the map already,
    which some process got in one of the ways reported.

  A descriptor taken from lacd itself, with `pidfd_getfd` or `ptrace`, is
  reported as an attach-level `access_check` on lacd (session 1), from the
  time lacd has registered itself, shortly after it starts; what the taker
  then does with it is reported as above. The checks lacd runs on itself
  notice a hook that no longer fires or is no longer attached, not an entry
  of a map that was changed. Root can also change the kernel side's memory
  without a descriptor, from a module or an eBPF program of its own; loading
  one is reported (`module_load`, `bpf_prog`), what it does is not. So
  lacd's records alone cannot rule out a root that tampered with the kernel
  side; whether root on the machine could have is for the receiver to judge
  from the boot state an attestation shows and from the lockdown mode.
- The lists are compared at each heartbeat, and again a second after one
  finds something new. A disagreement is reported up to one interval and a
  second after it starts, 11 seconds by default, and one that lasts less
  than an interval can go unnoticed.
- lacd's signing key is in its memory. Root on the machine can read it there;
  doing so is an access to session 1 and is reported, by a lacd that is still
  honest. A copy of the key can sign records after the receiver's last
  attestation, whose checkpoint ties the records before it to the TPM; root
  that can ask the TPM for quotes itself can make checkpoints too, unless the
  boot state the attestation shows rules that out.
- Where the machine's owner set a password on the TPM's endorsement
  hierarchy and did not give it to lacd, an attestation carries only the EKs
  kept in the TPM (at `0x81010001` and `0x81010002`), or none, and
  activation answers `error endorsement auth required`; making an EK and
  activating with a low-range one (`L-1`, `L-2`) both need the password.
  Given it, lacd holds it in its memory, where root can read it.
- Where the owner hierarchy has a password as well, the TPM's signing key
  is made under the null hierarchy, and is a new key after every reboot.
- A verified EK and a valid activation show that a real TPM signed the
  quote, not that the machine was not tampered with: what the registers say
  about the boot is still for the receiver to judge, and some TPMs have had
  flaws that let their keys be taken out of them.
- The EK identifies the machine's TPM, and so the machine, to every
  receiver of an attestation, the same way every time: the verdict's
  `ek.id`, made from the EK's key. It names the TPM that signed the quote
  only once an activation made for that attestation's `ak` and EK was
  answered, and the certificate verified: the machine sends the EK and its
  certificate unsigned, and can send another TPM's, whose `id` the verdict
  then gives with `"verified":true`. The EK certificate's name
  (`ek.certificate`) does not: the machine can make another file of an
  ECDSA-signed certificate that verifies just the same (`s` replaced by
  n − s), so it is no name to ban by. A TPM has an EK for each template,
  each with its own `id`, and the machine chooses which it sends
  ([verifying.md](verifying.md#remembering-a-tpm)).
- A firmware TPM whose maker hands its EK certificate out online is checked
  only once that certificate is fetched, by the machine (`lac-ek-fetch`) or
  by the receiver (`lac-verify ek-url`); whoever fetches it tells the maker
  which TPM it is asking about, from their address. `lac-ek-fetch` knows
  only AMD's and Intel's addresses, and Intel's has not been tried on a real
  machine. Clearing an AMD firmware TPM from the firmware's setup keeps its
  EK (tried on one ASUS PN50), so a certificate fetched before still
  applies.
- The certificates of the TPM's chain and those the machine keeps come apart
  from the attestation, in as many requests as they take, and nothing ties
  them to it. lacd serves what it read for the latest attestation, whichever
  game asked for it; lists that changed in between (`lac-ek-fetch` wrote
  new ones) are the new ones. A receiver that does not pass them with
  `--certificates` checks the EK certificate without them. lacd reads the
  TPM's chain indices once, when it starts.
- Whether an EK certificate, or an authority above it, was revoked is
  checked only against the revocation lists the receiver passes with
  `--crl`, and is as fresh as they are; without them it is `unknown`. Delta
  CRLs, indirect CRLs and CRLs that cover only part of an authority's
  certificates are not used, nor is a CRL signed by any key but the issuer's
  own.
- Chains with certificates signed with SHA-1 (among the bundled authorities,
  older Infineon ones) verify, and say `"weak":"sha1"`; those with P-521 keys
  (roots of Infineon, NationZ, Nuvoton, Qualcomm and STMicro) verify too.
  Six of the collection's certificates (STMicro intermediates) are not strict
  DER, and are left out of the roots. Of its 335 intermediate authorities,
  331 chain to a root LAC knows; `ekroots/MANIFEST` lists the other four and
  why: they name their STMicro root in other string types than the root's
  own certificate does, and names are matched byte for byte.
- Issuers are found by name, except that an EK certificate whose issuer no
  certificate is named after may chain through a certificate the TPM holds
  with its key (`"issuer_matched_by":"key_id"`), as AMD Pluton TPMs need.
  That is not done above the EK certificate, nor with a built-in or added
  authority, nor where an authority of the chain has name constraints.
- An authority of an EK certificate's chain is accepted if it is valid either
  when the EK certificate was issued or now. One that has expired since makes
  the revocation status `unknown`, never `good`.
- The built-in roots are as of the last refresh (`roots_as_of` in the
  verdict), which a monthly job proposes when Microsoft's collection changes
  and which is made before each release; a receiver has it once it builds
  again. Until then a maker's new authority is unknown, and a receiver adds
  it with `--ek-roots-add`. The job only proposes a refresh; a person merges
  it.
- Records about the machine go to every registered game, so a game learns
  which modules and eBPF programs were loaded and which programs did that,
  opened a way into kernel memory or watched a whole CPU, with their paths.
  It learns nothing about other games' sessions. The journal holds all of
  it, so the user can see what was sent.
- A performance event opened on a whole CPU is reported only if it can see
  into user space; one that only counts is not. Those already open when a
  game registers are listed for it then, and not again.
- A user-space probe names a session only if that session had the file
  mapped when the probe was placed. One placed before the game maps the file
  is reported with session 0, and is not reported again when the game maps
  it. Probes placed before lacd started are not reported. The program of
  the process that placed one is recorded without its path, so if that
  process has exited before lacd looks, its `actor` record has no program
  and no hash.
- A module whose path is longer than 4095 bytes is reported without its path
  and is not hashed (`"hash_error":"path-too-long"`). So is the program of
  an `actor` that has exited, if its path is that long.
- `iommu` says what the kernel set up. A device can claim to be something
  else, and firmware can let a device reach memory before the kernel sets up
  the IOMMU; neither shows here.
- Registers 10, 11 and 15 replay only with IMA's and systemd's logs. IMA's
  is handed out only where the machine's owner allows it, and up to 16 MiB;
  otherwise register 10 is `unexplained` wherever IMA measures anything (it
  always measures `boot_aggregate`). IMA's log in the oldest template,
  `ima`, is not read. What else measures into registers 12 to 14 after
  boot, and systemd's NV-index registers, is not covered. systemd's log has
  been checked against systemd 259's `systemd-pcrextend` in the VM tests,
  not against a machine that booted a unified kernel image.
- lacd reads what systemd and IMA added to their logs at every attestation,
  and IMA's whole log when it starts, on its thread that asks the TPM; a
  large IMA log delays attestations, not the rest of lacd. Each time a log
  grew, lacd copies and hashes it whole, so for a moment it holds it twice.
- An attestation leaves out a kernel command line longer than 4096 bytes,
  so that it fits in one reply; one measured only as a digest (below) is then
  not reported.
- A kernel command line that a boot stage measures only as a digest (a
  unified kernel image's built-in one, and the one Linux's EFI stub
  measures) is reported only if it matches `/proc/cmdline`, which it does
  not where the kernel adds to it itself. A unified kernel image's is read
  from register 11, which replays only with systemd's log where systemd
  measures into it after boot. The forms these are measured in were taken
  from systemd's and Linux's sources and test logs built to match, not from
  real machines' logs.
