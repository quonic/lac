# SPDX-License-Identifier: AGPL-3.0-or-later
#
# LAC for Fedora, built in COPR (or mock) from a release tarball made with
# "make dist". The Odin compiler is needed only to build: the release named
# below is built from its source tarball first and is not installed.
# libbpf is the distribution's.

%global odin_version dev-2026-12
# The SHA-256 of Source1, checked in %%prep: Odin compiles everything in the
# package, and the forge it comes from could serve other source under the
# same tag. It changes with odin_version.
%global odin_sha256 7e696509647cba80d67648ed65ae2302c490d50c6132314ba69fdacec38f5c1c
%global selinuxtype targeted
%global modulename lac
# Odin does not write the debugging information find-debuginfo looks for.
%global debug_package %{nil}
# What every make below is told; each runs in the unpacked tarball.
%global lac_make LIBBPF=system ODIN=$PWD/Odin-%{odin_version}/odin PREFIX=%{_prefix} LIBDIR=%{_libdir} UNITDIR=%{_unitdir} SELINUXDIR=%{_datadir}/selinux/packages/%{selinuxtype}
# Odin dev-2026-12 builds with LLVM 22 or older. Fedora 45's llvm is 23, and
# its LLVM 22 is llvm22-devel, whose llvm-config build_odin.sh is pointed at;
# on Fedora 44, llvm is 22 and build_odin.sh finds it on its own.
%if 0%{?fedora} >= 45
%global odin_llvm_config %{_bindir}/llvm-config-22
%endif

Name:           lac
Version:        0.1.0
Release:        1%{?dist}
Summary:        Linux Anti-Cheat: reports what touches a game, from the kernel

# AGPL-3.0-or-later: lacd, lac-verify, everything not named below
# GPL-2.0-only: the eBPF programs (bpf/), built into lacd
# MPL-2.0: the client library and the lac program (client/)
# Zlib: Odin's core library, compiled into the programs, and the part of
#   its deflate (in lacd) that comes from zlib-ng
# Apache-2.0 WITH LLVM-exception: the part of Odin's runtime that comes from
#   compiler-rt (its float to 128-bit integer conversions), compiled into
#   lacd, lac-verify and lac-ek-fetch
# BSD-1-Clause: the parts of Odin's core:crypto from fiat-crypto and BearSSL
#   (field arithmetic, big integers, RSA, AES, constant-time helpers),
#   compiled into lacd and lac-verify
# BSL-1.0: Odin's float parsing and formatting (from fast_float and Zmij),
#   compiled into lacd, lac-verify and lac-ek-fetch
# Unicode-3.0: Odin's Unicode tables, generated from the Unicode Character
#   Database, compiled into lacd, lac-verify and lac-ek-fetch
# Unlicense: the part of Odin's sort from blitsort, compiled into lacd and
#   lac-verify
# BSD-3-Clause: Odin's table of Latin-1 character properties, which follows
#   Go's, compiled into lacd, lac-verify and lac-ek-fetch
License:        AGPL-3.0-or-later AND GPL-2.0-only AND MPL-2.0 AND Zlib AND Apache-2.0 WITH LLVM-exception AND BSD-1-Clause AND BSL-1.0 AND Unicode-3.0 AND Unlicense AND BSD-3-Clause
URL:            https://git.spyingwind.com/quonic/lac
Source0:        %{url}/releases/download/v%{version}/lac-%{version}.tar.gz
Source1:        https://github.com/odin-lang/Odin/archive/refs/tags/%{odin_version}.tar.gz#/Odin-%{odin_version}.tar.gz

# bpf/vmlinux.h in the tarball describes an x86_64 kernel.
ExclusiveArch:  x86_64

BuildRequires:  make
BuildRequires:  gcc
BuildRequires:  clang
BuildRequires:  llvm
%if 0%{?fedora} >= 45
BuildRequires:  llvm22-devel
%else
BuildRequires:  llvm-devel
%endif
# Odin assembles the static client's entry point with it.
BuildRequires:  nasm
BuildRequires:  bpftool
BuildRequires:  libbpf-devel
BuildRequires:  checkpolicy
BuildRequires:  policycoreutils
BuildRequires:  selinux-policy-devel
BuildRequires:  systemd-rpm-macros

%{?systemd_requires}
Requires:       (%{name}-selinux = %{version}-%{release} if selinux-policy-%{selinuxtype})
# lac-ek-fetch fetches with it, for TPMs that hold no EK certificate.
Recommends:     curl

%description
LAC loads eBPF programs into the kernel's security hooks and reports what
reaches into a registered game's processes: who attached to or read its
memory, what code was mapped into it, which modules and eBPF programs were
loaded. lacd signs what it records, and has the TPM vouch for its key; a
game passes the records on to its server, which checks them with lac-verify.
LAC reports and does not block. lacd needs a kernel with the BPF LSM active.

%package devel
Summary:        The LAC client library, for games to build in
License:        MPL-2.0
Provides:       %{name}-static = %{version}-%{release}

%description devel
The header and static library a game links to register with lacd and fetch
its reports.

%package selinux
Summary:        SELinux policy module for lacd
License:        AGPL-3.0-or-later
BuildArch:      noarch
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
%{?selinux_requires}

%description selinux
A domain of its own for lacd, lacd_t, and a label for its socket.

%prep
echo "%{odin_sha256}  %{SOURCE1}" | sha256sum -c -
%autosetup -n lac-%{version}
%setup -q -T -D -a 1 -n lac-%{version}
# The licenses, under names of their own: %%license puts them all in one
# directory, where four files called LICENSE would be one.
cp -p bpf/LICENSE LICENSE.bpf
cp -p client/LICENSE LICENSE.client
cp -p Odin-%{odin_version}/LICENSE LICENSE.odin
cp -p Odin-%{odin_version}/base/runtime/LICENSE-compiler-rt.txt LICENSE.odin-compiler-rt
cp -p Odin-%{odin_version}/core/compress/deflate/LICENSE-zlib-ng.md LICENSE.odin-zlib-ng
# The Unicode license asks for its notice with every copy; Odin has it only
# in the source its tables are in.
sed -n '/UNICODE LICENSE V3/,/authorization of the copyright holder\./{s/^\t//;p}' \
    Odin-%{odin_version}/core/unicode/generated.odin >LICENSE.odin-unicode
tail -n 1 LICENSE.odin-unicode | grep -q 'authorization of the copyright holder\.'
# Odin's table of Latin-1 character properties follows Go's and carries no
# notice of its own; Go's license is shipped for it, to be safe.
cp -p packaging/LICENSE-go.txt LICENSE.odin-go

%build
# Odin is only used to build LAC and is not shipped. build_odin.sh wants
# clang++, and Fedora's C++ flags, exported by %%build, break it under g++.
pushd Odin-%{odin_version}
env -u CFLAGS -u CXXFLAGS -u LDFLAGS CC=clang CXX=clang++ %{?odin_llvm_config:LLVM_CONFIG=%{odin_llvm_config}} ./build_odin.sh release
popd
%make_build build %{lac_make}
make selinux

%check
make check %{lac_make}

%install
%make_install %{lac_make}
# The docs keep their places relative to each other, so that the links
# between them work: README.md, docs/ with docs/schema/, and the package's
# own README under packaging/rpm/.
%{__make} install-docs DESTDIR=%{buildroot} DOCDIR=%{_pkgdocdir}

%post
%systemd_post lacd.service lac-ek-fetch.service lac-ek-fetch.timer
if [ -r /sys/kernel/security/lsm ] && ! grep -qw bpf /sys/kernel/security/lsm; then
    echo "lac: the BPF LSM is not active, and lacd will not start without it;" >&2
    echo "lac: add bpf to lsm= on the kernel command line (see %{_pkgdocdir}/docs/installing.md)" >&2
fi

%preun
%systemd_preun lacd.service lac-ek-fetch.service lac-ek-fetch.timer

%postun
%systemd_postun_with_restart lacd.service

%pre selinux
%selinux_relabel_pre -s %{selinuxtype}

%post selinux
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp

%postun selinux
if [ $1 -eq 0 ]; then
    %selinux_modules_uninstall -s %{selinuxtype} %{modulename}
fi

%posttrans selinux
%selinux_relabel_post -s %{selinuxtype}

%files
%license LICENSE LICENSE.bpf LICENSE.client LICENSE.odin LICENSE.odin-compiler-rt LICENSE.odin-zlib-ng LICENSE.odin-unicode LICENSE.odin-go
%doc %{_pkgdocdir}
%{_bindir}/lacd
%{_bindir}/lac
%{_bindir}/lac-verify
%{_bindir}/lac-ek-fetch
%{_unitdir}/lacd.service
%{_unitdir}/lac-ek-fetch.service
%{_unitdir}/lac-ek-fetch.timer

%files devel
%license client/LICENSE
%{_includedir}/lac_client.h
%{_libdir}/liblac_client.a

%files selinux
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp
%ghost %verify(not md5 size mode mtime) %{_sharedstatedir}/selinux/%{selinuxtype}/active/modules/200/%{modulename}

%changelog
* Mon Dec 07 2026 quonic - 0.1.0-1
- First package
