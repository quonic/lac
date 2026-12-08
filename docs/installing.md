# Installing and running lacd

See [building.md](building.md) for what the machine needs and how to build.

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

## Running it by hand

Without the service, the daemon is started by hand, as root. It listens on
`/run/lac/lacd.sock` unless told otherwise:

```sh
lacd [--socket <path>] [--heartbeat <seconds>]
```

`--heartbeat` sets how often lacd checks on itself and prints a heartbeat;
the default is 10 seconds. `lacd --platform` prints only the
[platform record](records.md#the-platform-record) and needs no privileges.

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

SELinux is asked before LAC's kernel side is. What SELinux refuses a process,
LAC never hears of. The same goes for lacd's test of its own hooks, which has
to get past SELinux to reach them; the module's rules allow what the test
does.
