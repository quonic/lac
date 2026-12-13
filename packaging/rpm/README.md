# The Fedora package

`lac.spec` builds LAC from a release tarball made with `make dist`, with the
Odin release it names built from source first, and the distribution's
libbpf. It makes three packages: `lac` (lacd, lac, lac-verify, lac-ek-fetch
and the units), `lac-devel` (the client's header and static library) and
`lac-selinux` (the policy module, loaded by its scriptlets).

## Building it

On Fedora, as a user in the `mock` group:

```sh
sudo dnf install rpm-build rpmdevtools rpmlint mock copr-cli
sudo usermod -aG mock "$USER"     # then log in again

# The release tarball. VERSION must be the spec's Version.
make dist VERSION=0.1.0
mkdir -p ~/rpmbuild/SOURCES
cp build/lac-0.1.0.tar.gz ~/rpmbuild/SOURCES/
spectool -g -s 1 -C ~/rpmbuild/SOURCES packaging/rpm/lac.spec   # Odin's source

rpmlint packaging/rpm/lac.spec
rpmbuild -bs packaging/rpm/lac.spec
mock -r fedora-44-x86_64 --rebuild ~/rpmbuild/SRPMS/lac-0.1.0-1.*.src.rpm
mock -r fedora-45-x86_64 --rebuild ~/rpmbuild/SRPMS/lac-0.1.0-1.*.src.rpm
rpmlint /var/lib/mock/fedora-4[45]-x86_64/result/*.rpm
```

mock builds without network access, from the two tarballs only, and runs
the unit tests (`make check`) in `%check`. It leaves the packages in
`/var/lib/mock/fedora-<release>-x86_64/result`.

It builds for Fedora 44 and 45. Odin `dev-2026-12` builds only with LLVM 22
or older; Fedora 44's `llvm` is 22, and Fedora 45's is 23, so there the
spec has Odin built with `llvm22-devel` instead. LAC's own C and eBPF code
is built with the release's `clang` either way.

## Testing it in a VM

In LAC's tree, on a Fedora machine with the packages for its own release
built:

```sh
make vm-test-rpm
```

installs `lac` and `lac-selinux` in the throwaway guest of
`make vm-test-service`, runs its tests of lacd as a service, and removes
the packages; see [docs/building.md](../../docs/building.md#testing-in-a-vm)
for what it does and does not cover. virtme-ng's guest runs this machine's
own files, with this machine's kernel, so the packages must install on
the machine's release; `RPMDIR` names those built for it by default.

It has passed so on a Fedora 45 machine, with the `fc45` packages, and
with the `fc44` packages as well, which install there; that is Fedora 44's
package in Fedora 45's userland and kernel, not on Fedora 44 itself, which
has not been tried.

## Another Odin release

Odin compiles everything in the package, so `lac.spec` pins its source by
SHA-256 as well as by name, and `%prep` stops if `Source1` does not match.
To move to another release, change `odin_version` and `odin_sha256`
together. The forge makes the tarball on request, so fetch it twice
(`spectool -g -s 1` into two empty directories) and check that both give
the same `sha256sum`, and that it holds the commit the tag names:

```sh
zcat Odin-<release>.tar.gz | git get-tar-commit-id
git ls-remote https://github.com/odin-lang/Odin refs/tags/<release>
```

Then put that SHA-256 in `odin_sha256`. docs/building.md says where else
the release is named.

## Trying the package

On a Fedora machine or VM that can be lost (lacd loads eBPF programs):

```sh
sudo dnf install /var/lib/mock/fedora-44-x86_64/result/lac-0.1.0-1.fc44.x86_64.rpm \
    /var/lib/mock/fedora-44-x86_64/result/lac-selinux-0.1.0-1.fc44.noarch.rpm
sudo systemctl enable --now lacd
systemctl is-active lacd                       # active
ps -o label= -C lacd                           # system_u:system_r:lacd_t:s0
nonce=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
lac run -- lac report 0 "$nonce" | lac-verify report --nonce "$nonce"   # {"valid":true,...
sudo ausearch -m avc -ts boot -c lacd          # <no matches>
sudo dnf remove lac lac-selinux                # stops lacd, unloads the module
```

## Publishing it in COPR

With a Fedora account, log in at https://copr.fedorainfracloud.org, and put
the API token from https://copr.fedorainfracloud.org/api/ in
`~/.config/copr`. Then:

```sh
copr-cli create lac --chroot fedora-44-x86_64 --chroot fedora-45-x86_64 \
    --description "LAC (Linux Anti-Cheat): reports what touches a game, from the kernel" \
    --instructions "sudo dnf copr enable quonic/lac && sudo dnf install lac"
copr-cli build lac ~/rpmbuild/SRPMS/lac-0.1.0-1.fc44.src.rpm
```

COPR builds the source package in mock for each chroot, without network
access by default, which the build does not need.

For a release, the tarball from `make dist` is attached to the release
`v<version>` in the forge, where `Source0` points, and the spec's `Version`
and `%changelog` are updated.
