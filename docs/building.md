# Building and testing

## Requirements

- Linux 6.12 or later, built with BTF and with the BPF LSM active (`bpf` in
  `/sys/kernel/security/lsm`).
- To build: `clang`, `llvm-objdump`, `bpftool`, `libbpf-devel`, `nasm`, `odin`, a C compiler, and the
  development files for libelf, zlib and zstd. The Odin release LAC is built
  with is `dev-2026-12`; Odin makes no promise that its language or library
  stay the same from one release to the next, so another may not work.
  Moving to another release means changing it, and its SHA-256, in two
  places: `ODIN_URL` and `ODIN_SHA256` in
  `.forgejo/workflows/update-ek-roots.yml` (the binary release), and
  `odin_version` and `odin_sha256` in `packaging/rpm/lac.spec` (the source
  tarball; see
  [packaging/rpm/README.md](../packaging/rpm/README.md#another-odin-release)).
- To test: `virtme-ng`, QEMU, and access to `/dev/kvm`. No root on the host.
  With `swtpm` installed the guest gets a software TPM and the attestation
  tests run; without it they are skipped. Those tests also use `openssl` and
  `xxd`. Four more groups of tests run only if what they need is there:
  games in containers (`bwrap`), games in the Steam Linux Runtime (Steam's
  "sniper" runtime, installed for the current user), games under Wine (a
  64-bit `wine`, and a MinGW cross compiler, `x86_64-w64-mingw32-gcc`, for
  `make` to build the Windows program with: `wine`, `mingw64-gcc` and
  `mingw64-winpthreads-static` on Fedora, `wine64` and
  `gcc-mingw-w64-x86-64` on Debian and Ubuntu), and lacd in its SELinux
  domain (`checkpolicy`, `policycoreutils`, and a machine that uses
  SELinux).
  `make vm-test-selinux` needs `genisoimage` (or `xorrisofs` or `mkisofs`),
  `curl` and `gpgv` as well, and downloads a Fedora Cloud image.

### Fedora packages

To build (`libbpf-devel` brings the development files of libelf, zlib and
zstd along; Odin is not among these, see above for its release):

```bash
sudo dnf install clang llvm bpftool libbpf-devel nasm
```

To test, with the attestation tests and `make vm-test-selinux`:

```bash
sudo dnf install virtme-ng qemu-system-x86 swtpm swtpm-tools openssl xxd genisoimage curl gpgv
```

The groups of tests that need more are listed above.

## Building

```sh
git submodule update --init
make
```

`make` also runs the unit tests of `lacd/crosscheck`, `lacd/buildid`,
`evidence`, `ekroots` and `tools/schema`, which need no VM.

`make` builds everything: what is installed, `lac-hwcheck`, the stand-ins the
VM tests run, and the unit tests. The parts have targets of their own:

| Target | What it does |
|---|---|
| `make build` | What `make install` installs, and nothing else |
| `make check` | The unit tests, and the check that the eBPF object cannot touch user memory |
| `make fixtures` | The stand-in games and cheat of the VM tests, and `build/schema-check`, which checks what they print |
| `make dist` | A source tarball, `build/lac-<VERSION>.tar.gz` (see below) |
| `make dist-bin` | A tarball of static programs, `build/lac-<VERSION>-<arch>.tar.gz` (see below) |

lacd links libbpf statically, from the copy pinned in `third_party/libbpf`
that `git submodule update --init` fetches. `make LIBBPF=system` links the
distribution's shared libbpf instead, with its headers from
`pkg-config --variable=includedir libbpf` (`LIBBPF_INCLUDEDIR` and
`LIBBPF_LIBDIR` name other places). The tests have run with libbpf 1.7.0
(the pinned copy) and with Fedora 44's 1.6.3.

`build/vmlinux.h`, the kernel's types that the eBPF programs are compiled
against, is made from the BTF of the kernel the machine runs
(`/sys/kernel/btf/vmlinux`, or `VMLINUX_BTF=<file>`), unless there is a
`bpf/vmlinux.h`. CO-RE makes the object portable to other kernels either way.

### A release tarball

```sh
make dist VERSION=0.1.0
```

makes `build/lac-0.1.0.tar.gz`: the files git has at `HEAD`, plus the
`vmlinux.h` of the machine making it, as `bpf/vmlinux.h`. It holds no
`third_party/libbpf`, so it builds with `LIBBPF=system`, and it builds
offline and without looking at the building machine's kernel:

```sh
tar xf lac-0.1.0.tar.gz && cd lac-0.1.0
make build check LIBBPF=system
```

The Fedora package is built that way; see `packaging/rpm/lac.spec` and
[installing.md](installing.md#from-a-package).

### A tarball of static programs

```sh
make dist-bin VERSION=0.1.0
```

makes `build/lac-0.1.0-x86_64.tar.gz`, for machines LAC is not packaged
for ([installing.md](installing.md#from-a-binary-tarball)), and its SHA-256
in `build/lac-0.1.0-x86_64.tar.gz.sha256`. It holds what `make install`
installs below `PREFIX` (`/usr/local` by default, which the units name),
with `lacd`, `lac-verify` and `lac-ek-fetch` linked statically in
`build/static/` and stripped of debugging information, and `lac` as it
always is. The three are static PIE (`-static-pie`): like the programs
`make` builds, they are loaded at a random address and their relocations
are made read-only before they start. `lac` is linked statically at a fixed
address, here as in `make`'s build, because it has no C library to
relocate it; the licenses of everything linked into them, with
`packaging/static-licenses.md` saying which is where; and the docs, as
`make install-docs` installs them: the README, `docs/` with the schemas,
and `packaging/rpm/README.md`, each in its place in the source. The Fedora
package installs the same. lacd is
linked with the pinned libbpf in `third_party/libbpf`, so `LIBBPF=system`
does not work here. If `make install` would put anything outside `PREFIX`,
as it does with a `UNITDIR` or `BINDIR` elsewhere, `make dist-bin` names it
and stops, since the tarball holds only what is below `PREFIX`.

The SELinux module, `build/lac.pp`, goes in where `checkmodule` and
`semodule_package` are installed. It is made as `make selinux` makes it,
so again only if `packaging/selinux/` changed since. `DIST_SELINUX=no`
leaves it out, even if `build/lac.pp` is there, and `DIST_SELINUX=yes`
makes it or fails.

It needs the static libraries of libelf, zlib, zstd and the GNU C library,
built position-independent (`-fPIE` or `-fPIC`), as a static PIE needs;
the linker refuses one that is not. On Fedora, three of them are packages,
built so:

```sh
sudo dnf install zlib-ng-compat-static libzstd-static glibc-static
```

Fedora has no static libelf (`elfutils-libelf-devel-static` is gone), so
build one from Fedora's own elfutils source, in a directory of its own
(this needs `flex`, `bison` and `gettext-devel` as well). elfutils builds
its `libelf.a` with code that is not position-independent unless told
otherwise, hence the `CFLAGS`:

```sh
mkdir ~/elfutils && cd ~/elfutils
dnf download --source elfutils
rpm2cpio elfutils-*.src.rpm | cpio -id
tar xf elfutils-*.tar.bz2 && cd elfutils-0.*/
./configure --disable-debuginfod --disable-libdebuginfod --without-bzlib --without-lzma \
	CFLAGS="-g -O2 -fPIE"
make -C lib && make -C libelf libelf.a
```

and name the directory that holds `libelf.a` with `STATIC_LIBDIR`, back in
LAC's tree:

```sh
make dist-bin VERSION=0.1.0 STATIC_LIBDIR=$HOME/elfutils/elfutils-0.197/libelf
```

The license texts of libelf, zstd and the C library are copied from the
directories in `STATIC_LICENSEDIRS`, Fedora's `/usr/share/licenses/...` by
default; elsewhere, name the directories that hold them. The tarball has
been built so in a Fedora 44 container, with Odin `dev-2026-12`, and run on
another Fedora 44 machine; other distributions are untried.

Built twice from the same commit with the same tools and the same
`libelf.a`, with Odin at the same path, the tarball is the same, byte for
byte, whatever directory the tree is in and whatever the umask: its files
carry the time of the last commit, no owner, and modes the umask does not change;
`liblac_client.a` holds no times (`ar D`); and the programs name their
source relative to the tree, and Odin's as `odin/` (`-ffile-prefix-map` for
clang, `-path-prefix-map` for Odin). Odin's path still counts for `lac`:
nasm, which assembles its entry point from Odin's tree, writes the path of
that file into it and has no way to be told otherwise, and the build ID
the linker gives `lac` changes with it. This has been checked by building
the tarball in two directories of a Fedora 44 container, `/w1` and
`/build/other/place`, the second with umask 077, which gave the same
SHA-256; with Odin at another path as well, only `lac` differed, in its
build ID.

## Testing in a VM

```sh
make vm-test
```

`make vm-test` boots the host's kernel in a throwaway guest, runs
`tests/vm/guest.sh` as root inside it, and exits 0 only if every test passed.
The guest sees the host filesystem read-only under a discarded overlay.
Output is one `ok` / `not ok` line per test, ending in `LAC_VM_RESULT=pass`
or `fail`; the full log is kept in `build/vm-test.log`.

- `LAC_KERNEL=v6.12 make vm-test` boots another kernel (a version to download,
  or a path to a kernel image). Versions are downloaded from Ubuntu's
  mainline builds, and unpacked with `dpkg`, or with `ar` and `tar` where
  there is no `dpkg`. v6.12 is the oldest kernel LAC supports.
- `LAC_VM_TIMEOUT=600 make vm-test` changes the time limit in seconds.
- `LAC_STEAM_RUNTIME=<directory> make vm-test` names the Steam Linux Runtime
  to test in; empty for none.

In these tests lacd runs with the capabilities its systemd unit leaves it,
which the script reads from the unit.
At the end, every record each lacd printed, every verdict lac-verify
printed, with the records of the valid reports, and every state file it
wrote are checked against the schemas in [docs/schema](schema/), and a
record, verdict or field they do not describe fails the test. The check is
`build/schema-check`, which does the part of JSON Schema those schemas use
(`tools/schema`), so the tests need no validator from elsewhere. It refuses
fields a schema leaves open, and values not among those `x-strict-enum`
lists (`--strict`), so that the schemas keep up with what lacd and
lac-verify print. Each kind of output must also be there, in at least a
number of lines the test sets, so that a check of nothing does not pass.
`make vm-test-service` checks the same, with lacd's records from the
journal: the lines lacd wrote to its standard output, not those it wrote
to its standard error.
The guest's kernel is booted with `ima_policy=tcb`, so that IMA measures
files and its log can be tested.

```sh
make vm-test-service
```

boots the same guest with systemd in charge, installs LAC into it with
`make install`, and tests lacd as the service: started from its unit, with
everything the unit takes away. This uses a mode that virtme-ng calls
experimental, and the guest starts this machine's own services as well, since
its files are this machine's; it has passed here and may not everywhere. Its
log is `build/vm-test-service.log`.

```sh
make vm-test-rpm
```

does the same with LAC installed from the Fedora packages, built in mock as
`packaging/rpm/README.md` says, instead of with `make install`: it installs
`lac` and `lac-selinux` from `RPMDIR` with `rpm`, runs the same tests, and
removes the packages again, checking that lacd ran until then, that
removing them stops it, and that its files go. `RPMDIR` is
`/var/lib/mock/fedora-<release>-x86_64/result` by default, `<release>`
being this machine's Fedora release; it must hold one `lac` and one
`lac-selinux` package, which is checked before anything is built. The
guest has this machine's files, its package database and its programs
among them, so the packages must be for this machine's Fedora release; the
guest gets 4 GB of memory to copy that database into. Packages from mock
are not signed, and are installed with `--nosignature`. The tests run the
programs the packages installed, `/usr/bin/lac-verify` among them; only
the stand-in cheat comes from `build/`. lac-selinux's scriptlets cannot
load the SELinux module in the guest, whose root cannot reach the
machine's module store; the test says so, and runs lacd in its domain with
the package's module linked with this machine's policy instead, as
`make selinux-check` links the one it builds, and labels lacd with the
file contexts in the module the package installed. Its log is
`build/vm-test-rpm.log`. It has passed on a Fedora 45 machine with the
`fc45` packages, and with the `fc44` ones, which install there: Fedora 44's
package in Fedora 45's userland and kernel, not on Fedora 44 itself.

### SELinux where it enforces

```sh
make vm-test-selinux
```

boots a Fedora Cloud image in a throwaway VM, where SELinux enforces and the
files carry the labels of a real installation, which virtme-ng's guests do
not have. It installs LAC there with `make install`, loads the SELinux
module as a package would, and starts lacd from its unit. A game registers
as root, and as a confined user (`user_t`) and a confined administrator
(`staff_t`) logged in over ssh; lacd hashes files, reports an access, and the
TPM vouches for its key. The test fails if SELinux refused lacd anything, or
refused a game anything of lacd's. It also makes the domain permissive and
back, as [installing.md](installing.md#selinux) says to.

The image is downloaded the first time, about 600 MB, into `build/fedora`,
and checked against the release's checksums, which are checked against
Fedora's signing key for the release, from the `fedora-gpg-keys` package
(in `/etc/pki/rpm-gpg` or `/usr/share/pki/rpm-gpg`). Where that key is not
installed, as on a machine that does not run Fedora, nothing shows the
checksums are Fedora's, and the test stops before downloading the image;
`LAC_TRUST_UNSIGNED_IMAGE=1 make vm-test-selinux` goes on and trusts them
as fetched. The VM writes nothing back to the image. It needs
`qemu-system-x86_64`, `genisoimage` (or `xorrisofs` or `mkisofs`, which take
the same options), `curl` and `gpgv`, and `swtpm` for the TPM tests.
`LAC_FEDORA=45 make vm-test-selinux` boots another release; the default is
this machine's, if it runs Fedora, and 44 otherwise. Its log is
`build/vm-test-selinux.log`.

Do not load the BPF programs or run the fixtures on a machine you care about;
`guest.sh` refuses to run outside the guest for that reason.

## Testing on real hardware

The VM tests only ever see a software TPM and the firmware QEMU boots with.
`lac-hwcheck` tries the same TPM checks on a real machine's TPM and
firmware. It loads no eBPF and needs no lacd: it reads the TPM's registers
and event log, and has the TPM make keys it does not keep, sign with them
and answer challenges made for them. It also times how long the TPM takes
to sign (the `# TPM2_Sign` line), which is what signing every report in the
TPM, rather than with the key in lacd's memory, would cost.
Copy the project to the machine, then:

```sh
make
sudo build/lac-hwcheck --save hwcheck-results
```

Instead of root, membership of the group that owns `/dev/tpmrm0` (`tss` on
most distributions) is enough. It prints one `ok` / `not ok` line per check,
then lines starting with `#` about what it found, and exits 0 only if every
check passed. `--save` writes what it fetched and what the checks made of it
to a new directory; those files identify the machine, so share them only with
people you would tell that to.

If the only check that fails is that the EK certificate chains to a TPM
maker's root LAC knows, the `# issued by:` line names the authority that is
missing from `ekroots/`, and `# its issuer's certificate is at:` where the
EK certificate says that authority's certificate is. `--ek-roots-add
<directory>` checks against the certificates in a directory as well as the
built-in ones, and `--ek-roots <directory>` against them instead, as
[lac-verify's options](verifying.md#the-tpms-maker) do. Put the missing
authority there, and the root above it too with `--ek-roots`.

Firmware TPMs (AMD's and Intel's, built into the processor) often hold no
certificate for their EK; their makers hand it out online. lac-hwcheck
checks those lac-ek-fetch fetched to `/var/lib/lac/ek`, as lacd sends them,
or to the directory `--ek-supplied <directory>` names; fetching tells the
maker which TPM is asking
([installing.md](installing.md#ek-certificates-for-firmware-tpms)):

```sh
sudo build/lac-ek-fetch --dir ek
sudo build/lac-hwcheck --ek-supplied ek
```

`--ek-cert <file>` checks one fetched otherwise, as lac-verify's option
does, such as with tpm2-tools (`tpm2_createek -G rsa -u ek.pub -c ek.ctx`,
then `tpm2_getekcertificate -u ek.pub -o ek.der`), and `--ek-chain <file or
directory>` takes further certificates of its chain. On an AMD processor's
TPM, the certificates this fetches chain to the AMD roots built in.

A real game under Proton needs a desktop with Steam, and is tried by hand
with the installed service, following [real-game.md](real-game.md).

### Adding a missing authority

A missing intermediate needs nothing from anyone: lac-ek-fetch, or the
receiver with `--ek-chain`, fetches it, and it counts as soon as it chains
to a root LAC has. A missing root is different: no machine can prove a root
is a TPM maker's, so a person decides, once, for everyone. With `--save`,
lac-hwcheck writes what that takes to `authorities/` in the directory: the
certificates of the chain the machine had (from the TPM, from
`/var/lib/lac/ek` or from `--ek-chain`), named by their SHA-256, and a
`README.txt` that says what is missing, the TPM's maker and model, and
where each certificate says its issuer's is. The EK certificate is left
out, since it identifies the TPM; some makers give each TPM an authority of
its own (AMD Pluton TPMs do), which identifies it as well, and the README
says to look before sharing. The machine's owner opens an issue with those
files.

Whoever adds the authority trusts none of them as they are:

1. Fetch the root (or intermediate) from the maker: the `CA Issuers`
   address over https where the maker serves it so, its published list of
   authorities, or Microsoft's `TrustedTpm.cab`. Compare its SHA-256 with
   the one sent, and check that its key signs the certificate below it.
2. Add it to `EXTRA_ROOTS` or `EXTRA_INTERMEDIATES` in
   `tools/update-ek-roots`, with the maker's name, its SHA-256 and the
   address; the script fetches it again each time and stops if it changed.
3. Run `tools/update-ek-roots`, check `git diff ekroots/MANIFEST`, and
   commit, as [below](#refreshing-the-ek-roots).

Receivers have it once they build lac-verify again; until then they add it
with `--ek-roots-add`.

## Refreshing the EK roots

The TPM makers' authorities that EK certificates are checked against are
built into lac-verify and lac-hwcheck from `ekroots/`
([verifying.md](verifying.md#the-tpms-maker)). Each refresh changes what
receivers trust, so a person looks at it before it is merged, whichever way
it is made.

- `.forgejo/workflows/update-ek-roots.yml` runs on the 2nd of each month (and
  by hand). It runs `tools/update-ek-roots`, which stops if
  `TrustedTpm.cab`'s Authenticode signature does not check out against
  `tools/microsoft-root-ca-2011.pem` or AMD's roots are not the ones pinned
  in it, then the tests of `ekroots` and `evidence`, and if `ekroots/`
  changed, pushes a branch and opens a pull request. It needs Forgejo
  Actions with a runner labelled `docker` that can reach the network.
- Before each release, and whenever the job has not run, do the same by
  hand:

  ```sh
  tools/update-ek-roots     # needs curl, cabextract, openssl, odin; and osslsigncode
  git diff ekroots/MANIFEST
  make
  ```

  Without osslsigncode the script warns and goes on, and line 3 of
  `MANIFEST` says the cab's signature was not checked; the `ekroots` tests,
  which `make` runs, then fail, so install osslsigncode and run it again.
  `LAC_REQUIRE_SIGNATURE=1 tools/update-ek-roots` stops at once instead.
  Then check, in the `MANIFEST` diff: that new and removed authorities are
  ones the makers would add or drop; that no maker's roots changed without
  a reason; and that the `unchained` and `left-out` lines at the end, which
  say what does not chain and what was left out, did not grow unexplained.
  `make` runs the `ekroots` tests, which check that line 3 says the cab's
  signature was checked, that every certificate can be read, that at least
  as many intermediates chain as before, and that the `unchained` lines
  match. Commit `ekroots/` with the cab's date in the message.
