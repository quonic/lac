# Installing and running lacd

See [building.md](building.md) for what the machine needs and how to build.

## From a package

On Fedora, LAC is built as an RPM in COPR. Until the COPR project is set up,
`packaging/rpm/README.md` says how to build the package yourself; then:

```sh
sudo dnf copr enable quonic/lac
sudo dnf install lac
sudo systemctl enable --now lacd
```

`lac` holds `lacd`, `lac`, `lac-verify`, `lac-ek-fetch`, the units, and
the docs in `/usr/share/doc/lac`, laid out as in the source; `lac-devel`
the client's header and static library; and `lac-selinux` the SELinux module,
which is installed and loaded along with `lac` where the targeted policy is.
The unit is not enabled by installing it, as Fedora does for every service.
The package is built from a release tarball, with Odin `dev-2026-12` built
from its source first, and the distribution's libbpf. `make vm-test-rpm`
installs it in a throwaway VM and runs the service tests
([building.md](building.md#testing-in-a-vm)).

lacd needs the BPF LSM: `bpf` in `/sys/kernel/security/lsm`. Fedora's
kernels have it. Where it is missing, installing the package says so, and
lacd stops at once with `the BPF LSM is not active`. The fix is to add `bpf`
to the list of LSMs on the kernel command line, keeping the others, for
example with `grubby`:

```sh
cat /sys/kernel/security/lsm
sudo grubby --update-kernel=ALL --args="lsm=$(cat /sys/kernel/security/lsm),bpf"
```

and to reboot.

## From a binary tarball

For a machine LAC is not packaged for, `lac-<version>-x86_64.tar.gz` holds
the programs linked statically: they use no library of the machine's, and
run on any x86_64 Linux that LAC supports. No tarball has been published
yet; it is made with `make dist-bin`
([building.md](building.md#a-tarball-of-static-programs)), which writes its
SHA-256 beside it, in `lac-<version>-x86_64.tar.gz.sha256`. It holds what
`make install` installs, laid out as below `/usr/local`:

| Path | What it is |
|---|---|
| `bin/` | `lacd`, `lac`, `lac-verify` and `lac-ek-fetch`; `lac-ek-fetch` runs the machine's `curl` |
| `include/lac_client.h`, `lib/liblac_client.a` | The client's header and static library |
| `lib/systemd/system/` | `lacd.service`, `lac-ek-fetch.service` and `lac-ek-fetch.timer`, which name the programs in `/usr/local/bin` |
| `share/selinux/packages/lac.pp` | The SELinux module, if it was built along with the tarball |
| `share/licenses/lac/` | The licenses of LAC and of the libraries linked into the programs; its `README.md` says which is in which |
| `share/doc/lac/` | The README, these docs with their [schemas](schema/), and the Fedora package's README, in the places they have in the source, so that the links between them work |

What is unpacked as root runs as root, so check the tarball first, against
a SHA-256 you got from someone you trust, by a way other than the tarball
came; one that came along with it only shows that it was not damaged on
the way:

```sh
sha256sum -c lac-0.1.0-x86_64.tar.gz.sha256    # lac-0.1.0-x86_64.tar.gz: OK
```

It unpacks into `/usr/local`, without its first directory:

```sh
sudo tar -C /usr/local --strip-components=1 --no-same-owner --no-overwrite-dir \
    -xzf lac-0.1.0-x86_64.tar.gz
sudo systemctl daemon-reload
sudo systemctl enable --now lacd
```

`--no-overwrite-dir` leaves the directories that are already there as they
are. The units name `/usr/local/bin`; for another place, build the tarball
yourself with another `PREFIX` ([building.md](building.md#a-tarball-of-static-programs)).

Nothing is done beyond unpacking the files:

- Nothing updates it. A new release is unpacked over the old one the same
  way, then `sudo systemctl restart lacd`. The libraries linked into the
  programs (the GNU C library, libelf, zlib, zstd and libbpf) are those of
  the machine that built the tarball, and their fixes reach the programs
  only with a new tarball; so do new [EK roots](verifying.md#the-tpms-maker),
  which are built into `lac-verify`.
- Nothing checks for the BPF LSM: lacd stops at once with `the BPF LSM is
  not active` where it is missing; see [above](#from-a-package) for the fix.
- The SELinux module is not loaded. Where SELinux is used and the module is
  wanted ([SELinux](#selinux)):

  ```sh
  sudo semodule -i /usr/local/share/selinux/packages/lac.pp
  sudo restorecon -v /usr/local/bin/lacd
  sudo systemctl restart lacd
  ```

- `lac-ek-fetch.timer` is not enabled, as with the other ways in
  ([EK certificates for firmware TPMs](#ek-certificates-for-firmware-tpms)).
  `lac-ek-fetch` fetches with the machine's own `curl`, found in `PATH`,
  which the tarball does not hold; without it, it fails with
  `cannot run curl`.

To take it out again, stop the service, then remove the files the tarball
holds and nothing else:

```sh
sudo systemctl disable --now lacd lac-ek-fetch.timer
tar -tzf lac-0.1.0-x86_64.tar.gz | sed -n 's|^[^/]*/\(.*[^/]\)$|\1|p' |
    (cd /usr/local && sudo xargs rm -f)
sudo systemctl daemon-reload
```

and `sudo semodule -r lac` if the module was loaded. That leaves the
directories: those of LAC's own, now empty, go with

```sh
(cd /usr/local && sudo find share/doc/lac share/licenses/lac -depth -type d -empty -delete)
```

and the others, such as `/usr/local/lib/systemd/system`, may be in use.
It also leaves `/var/lib/lac`, which holds the EK certificates
`lac-ek-fetch` fetched, if it ran.

## From the source

```sh
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now lacd
```

`make install` puts `lacd`, `lac`, `lac-verify` and `lac-ek-fetch` in
`/usr/local/bin`, the client's header and a static library for it in
`/usr/local/include` and `/usr/local/lib`, and `lacd.service`,
`lac-ek-fetch.service` and `lac-ek-fetch.timer` where systemd looks for
units. `PREFIX`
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

## When it starts

The service is part of early boot (`sysinit.target`). It starts once the
real root filesystem is there, before `systemd-modules-load` loads the
modules listed in `/etc/modules-load.d/` and before udev loads the drivers
for the hardware it finds, so those are reported as `module_load` events.
Modules the initramfs loaded are earlier still; lacd lists them when it
starts, as [`existing_module` records](records.md#modules-loaded-before-lacd).
It reports itself ready before it has read their files, so it does not hold
up the boot for that.

lacd has to be on a filesystem the initramfs mounts, the root or `/usr`,
which `/usr/local` normally is part of. `enable` has it start at the next
boot; `enable --now` also starts it at once.

## What the service may do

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

What those records mean is in [records.md](records.md).

## A TPM whose endorsement hierarchy has a password

The TPM makes its endorsement keys (EKs), which show that it is a real TPM,
under its endorsement hierarchy, and a low-range EK (`L-1`, `L-2`) answers an
[activation](verifying.md#activation) only for someone who knows that
hierarchy's password. It is empty unless the machine's owner set one (with
`tpm2_changeauth -c e`, or a tool that took ownership of the TPM). If they
did, lacd makes no EK except one kept in the TPM at the TCG's handles
(`0x81010001`, `0x81010002`), which tpm2-tools and Windows often leave
there, and answers `activate` with `error endorsement auth required`.

The owner can give lacd the password as a systemd credential. The file holds
the password as `tpm2_changeauth` was given it; a newline at the end is not
part of it.

```sh
sudo install -d -m 0700 /etc/lac
sudo sh -c 'umask 077; cat >/etc/lac/endorsement-auth'   # type it, then Ctrl-D
sudo systemctl edit lacd
```

and in the editor, under `[Service]`:

```ini
LoadCredential=endorsement-auth:/etc/lac/endorsement-auth
```

Or encrypted, so that the file is of no use away from this machine:

```sh
sudo systemd-creds encrypt --name=endorsement-auth /etc/lac/endorsement-auth /etc/lac/endorsement-auth.cred
sudo rm /etc/lac/endorsement-auth
```

with `LoadCredentialEncrypted=endorsement-auth:/etc/lac/endorsement-auth.cred`
instead. Then `sudo systemctl restart lacd`. The line is not in the unit
already because systemd does not start a unit whose credential file is
missing. Since lacd starts [early in boot](#when-it-starts), before file
systems other than the root are mounted, the file has to be on the root
file system; for the encrypted form, so does systemd's own key,
`/var/lib/systemd/credential.secret`, unless it was encrypted with
`--with-key=tpm2` only. lacd reads the password once, when it starts, from
`$CREDENTIALS_DIRECTORY/endorsement-auth`, and never prints it; it is in
lacd's memory, where root can read it, as root could the file. If the
password changes or is cleared, change or remove the credential to match.
`lac-hwcheck --endorsement-auth <file>` takes the same file.

If the owner hierarchy has a password too, lacd makes its signing key (the
AK) under the null hierarchy, which no password locks; see
[verifying.md](verifying.md#activation) for what that changes.

## EK certificates for firmware TPMs

A TPM's maker certifies its endorsement key, and that certificate is what
tells a receiver the TPM is real ([verifying.md](verifying.md#the-tpms-maker)).
Chips mostly hold it. Firmware TPMs, built into AMD and Intel processors,
mostly do not: the maker hands it out online. `lac-ek-fetch` fetches it,
with the certificates of the chain above it, into `/var/lib/lac/ek`, where
lacd reads them at every attestation and sends them to games apart from it
([verifying.md](verifying.md#certificates-sent-apart)). Once is enough; the
certificate does not change:

```sh
sudo systemctl start lac-ek-fetch
journalctl -u lac-ek-fetch
```

```text
L-1: https://ftpm.amd.com/pki/aia/a9f1… -> /var/lib/lac/ek/L-1.der
L-1: http://ftpm.amd.com/pki/aia/CC5A… -> /var/lib/lac/ek/chain/9642….der
L-1: http://ftpm.amd.com/pki/aia/264D…: a root; not kept (a receiver takes roots only from its own list)
L-2: …
```

`sudo systemctl enable --now lac-ek-fetch.timer` fetches them again once a
month. Or run `sudo lac-ek-fetch` by hand, which takes `--dir <directory>`
to write elsewhere and `--endorsement-auth <file>` where the endorsement
hierarchy has a password; the unit takes the same credential as lacd, added
the same way (`systemctl edit lac-ek-fetch`). It needs curl.

Nothing it fetches has to be trusted, by the machine or the receiver: a
certificate counts only if it is for the TPM's own EK and chains to a root
the receiver chose, so the addresses being plain http does not matter. It
keeps nothing that is not for the TPM's key or not the issuer of the
certificate below it, and stops at a root.

Fetching tells the TPM's maker which TPM is asking, and from which address,
as `tpm2_getekcertificate` does. That is why it runs only when the
machine's owner starts it or enables the timer. A TPM that holds its
certificates needs none of this, and `lac-ek-fetch` says so and fetches
nothing; it knows the addresses of AMD and Intel only. A receiver can also
fetch the certificate itself instead
([verifying.md](verifying.md#fetching-an-ek-certificate)).

`lac-hwcheck` reads the same directory and says whether the certificate
there verifies.

## Running it by hand

Without the service, the daemon is started by hand, as root. It listens on
`/run/lac/lacd.sock` unless told otherwise:

```sh
lacd [--socket <path>] [--heartbeat <seconds>] [--ima-log]
```

`--heartbeat` sets how often lacd checks on itself and prints a heartbeat;
the default is 10 seconds. The endorsement hierarchy's password, where there
is one, is read from the file `endorsement-auth` in the directory the
environment variable `CREDENTIALS_DIRECTORY` names, as under systemd. `lacd --platform` prints only the
[platform record](records.md#the-platform-record) and needs no privileges.

## Handing out IMA's log

Where the kernel's IMA measures files, which it does only with a policy
(`ima_policy=tcb` on the kernel command line, or one loaded at boot), it
extends TPM register 10 with each and lists them. A receiver can replay that
register only with the list, and the list names the path and hash of every
file the policy measured, for every user of the machine: more than lacd
otherwise tells a game. lacd hands it to games only if the machine's owner
says so, with `--ima-log`; otherwise an attestation says it is withheld, and
register 10 stays unexplained. For the service, with a drop-in:

```sh
sudo systemctl edit lacd
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/lacd --ima-log
```

systemd's log of what it measures after boot (boot phases, the machine ID,
file systems) is handed out always; see
[the event log](verifying.md#the-event-log).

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

The domain enforces: what the module's rules do not allow, lacd is refused.
`make vm-test-selinux` checks that against Fedora's policy, on a Fedora
system where SELinux enforces (see [building.md](building.md#selinux-where-it-enforces)).
On a system whose policy differs and refuses lacd something it needs, the
domain can be made permissive again, without rebuilding the module:

```sh
sudo semanage permissive -a lacd_t
sudo systemctl restart lacd
```

SELinux then logs what it would have refused, `sudo ausearch -m avc -c lacd`
shows it, and `sudo semanage permissive -d lacd_t` makes the domain enforce
again. `semanage` is in the `policycoreutils-python-utils` package.

The module lets every process connect to lacd's socket, as the socket's
file mode does: games run in whatever domain their user's session has, such
as `user_t` for a confined user, and SELinux adds no limit of its own on who
may register.

SELinux is asked before LAC's kernel side is. What SELinux refuses a process,
LAC never hears of. The same goes for lacd's test of its own hooks, which has
to get past SELinux to reach them; the module's rules allow what the test
does.
