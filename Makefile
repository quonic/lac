# SPDX-License-Identifier: AGPL-3.0-or-later

BUILD      := build
LIBBPF_SRC := third_party/libbpf/src
LIBBPF_OUT := $(BUILD)/libbpf
LIBBPF_A   := $(LIBBPF_OUT)/libbpf.a

CLANG   ?= clang
BPFTOOL ?= bpftool
ODIN    ?= odin

BPF_ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

# Which libbpf lacd is linked with: "bundled", the pinned copy in
# third_party/libbpf, statically; or "system", the distribution's, as a
# shared library, with its headers in LIBBPF_INCLUDEDIR and, if the linker
# does not look there anyway, the library in LIBBPF_LIBDIR.
LIBBPF ?= bundled
ifeq ($(LIBBPF),system)
LIBBPF_INCLUDEDIR ?= $(or $(shell pkg-config --variable=includedir libbpf 2>/dev/null),/usr/include)
LIBBPF_LIBDIR     ?=
LIBBPF_DEP        :=
LACD_FLAGS        := -define:LAC_SYSTEM_LIBBPF=true $(if $(LIBBPF_LIBDIR),-extra-linker-flags:"-L$(LIBBPF_LIBDIR)")
# libbpf before 1.7 declares bpf_d_path() as taking a path that is not
# const, while the kernel's file->f_path is: a warning there, not an error.
BPF_CFLAGS        := -Wno-error=incompatible-pointer-types-discards-qualifiers
else ifeq ($(LIBBPF),bundled)
LIBBPF_INCLUDEDIR := $(LIBBPF_OUT)
LIBBPF_DEP        := $(LIBBPF_A)
LACD_FLAGS        :=
BPF_CFLAGS        :=
else
$(error LIBBPF must be "bundled" or "system")
endif

# The kernel's BTF that vmlinux.h is made from. A release tarball carries the
# header it was made with, in bpf/vmlinux.h, so that what it builds does not
# depend on the kernel of the machine building it.
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

# The version "make dist" and "make dist-bin" name the tarball with, and the
# machine "make dist-bin" builds for.
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo 0)
ARCH    := $(shell uname -m)

# Where "make install" takes lacd, lac, lac-verify and lac-ek-fetch from:
# $(BUILD), or $(STATIC) for the statically linked ones of "make dist-bin".
STATIC  := $(BUILD)/static
PROGDIR ?= $(BUILD)
PROGS   := $(PROGDIR)/lacd $(PROGDIR)/lac $(PROGDIR)/lac-verify $(PROGDIR)/lac-ek-fetch

# Where "make install" puts things, below DESTDIR.
PREFIX     ?= /usr/local
BINDIR     ?= $(PREFIX)/bin
INCLUDEDIR ?= $(PREFIX)/include
LIBDIR     ?= $(PREFIX)/lib
UNITDIR    ?= $(PREFIX)/lib/systemd/system
SELINUXDIR ?= $(PREFIX)/share/selinux/packages

FIXTURES := $(BUILD)/poke $(BUILD)/game $(BUILD)/reporter $(BUILD)/server $(BUILD)/libinject.so

# The Windows program the tests run under Wine, built only where a MinGW
# cross compiler is installed.
MINGW_CC ?= x86_64-w64-mingw32-gcc
ifneq ($(shell command -v $(MINGW_CC) 2>/dev/null),)
FIXTURES += $(BUILD)/wingame.exe
endif

.PHONY: all build fixtures check vm-test vm-test-service vm-test-rpm vm-test-selinux install uninstall selinux selinux-check dist dist-bin clean
all: build $(BUILD)/lac-hwcheck fixtures check

# What "make install" installs, and nothing else.
build: $(BUILD)/lacd $(BUILD)/lac $(BUILD)/lac-verify $(BUILD)/lac-ek-fetch $(BUILD)/liblac_client.a

# The stand-ins the VM tests run.
fixtures: $(FIXTURES)

# Static libbpf and its headers, from the pinned submodule. Built
# position-independent because Odin links executables as PIE.
$(LIBBPF_A): $(wildcard $(LIBBPF_SRC)/*.[ch]) $(LIBBPF_SRC)/Makefile
	@mkdir -p $(LIBBPF_OUT)
	$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1 \
		OBJDIR=$(abspath $(LIBBPF_OUT))/obj DESTDIR=$(abspath $(LIBBPF_OUT)) \
		INCLUDEDIR= LIBDIR= UAPIDIR= EXTRA_CFLAGS=-fPIC install

$(LIBBPF_SRC)/Makefile:
	git submodule update --init third_party/libbpf

# Kernel type definitions: the release tarball's, or else those of the kernel
# the build machine runs. CO-RE relocations make the compiled object portable
# to other kernels.
$(BUILD)/vmlinux.h:
	@mkdir -p $(BUILD)
	if [ -e bpf/vmlinux.h ]; then cp bpf/vmlinux.h $@; \
	else $(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@; fi

# -fms-extensions: recent kernels embed tagged structs anonymously, and
# vmlinux.h reproduces that; without the flag those members are dropped.
$(BUILD)/lac.bpf.o: bpf/lac.bpf.c bpf/lac_event.h $(BUILD)/vmlinux.h $(LIBBPF_DEP)
	$(CLANG) -g -O2 -Wall -Werror -target bpf -mcpu=v3 -D__TARGET_ARCH_$(BPF_ARCH) \
		-fms-extensions -Wno-microsoft-anon-tag $(BPF_CFLAGS) \
		-I$(BUILD) -I$(LIBBPF_INCLUDEDIR) -Ibpf -c $< -o $(BUILD)/lac.bpf.unlinked.o
	$(BPFTOOL) gen object $@ $(BUILD)/lac.bpf.unlinked.o

$(BUILD)/lacd: $(wildcard lacd/*.odin lacd/crosscheck/*.odin lacd/buildid/*.odin evidence/*.odin tpm/*.odin) $(BUILD)/lac.bpf.o $(LIBBPF_DEP)
	$(ODIN) build lacd -out:$@ -o:speed -vet $(LACD_FLAGS)

# The client as a program. Without a C library and linked statically, so
# that it also runs inside a container that has other libraries.
$(BUILD)/lac: $(wildcard client/lac/*.odin)
	@mkdir -p $(BUILD)
	$(ODIN) build client/lac -out:$@ -o:size -vet -no-crt -no-thread-local \
		-default-to-nil-allocator -reloc-mode:static -extra-linker-flags:"-static"

# Checks what lacd hands out; runs where the judging is done.
$(BUILD)/lac-verify: $(wildcard verify/*.odin evidence/*.odin ekroots/*)
	@mkdir -p $(BUILD)
	$(ODIN) build verify -out:$@ -o:speed -vet

# Fetches the EK certificates of a TPM that holds none, for lacd to send;
# see ekfetch/main.odin.
$(BUILD)/lac-ek-fetch: $(wildcard ekfetch/*.odin evidence/*.odin tpm/*.odin)
	@mkdir -p $(BUILD)
	$(ODIN) build ekfetch -out:$@ -o:speed -vet

# The same programs linked statically, for "make dist-bin": with the bundled
# libbpf, and libelf, zlib, zstd and the C library from their static
# libraries, looked for first in STATIC_LIBDIR if it is set. lac already is.
# libelf uses zstd, and Odin names zstd to the linker before libelf, so lacd
# names it again after.
ifneq ($(filter dist-bin $(STATIC)/%,$(MAKECMDGOALS)),)
ifneq ($(LIBBPF),bundled)
$(error make dist-bin links the bundled libbpf; leave LIBBPF unset)
endif
endif
STATIC_LIBDIR ?=
STATIC_LDFLAGS := -static$(if $(STATIC_LIBDIR), -L$(abspath $(STATIC_LIBDIR)))
STATIC_FLAGS   := -reloc-mode:static -extra-linker-flags:"$(STATIC_LDFLAGS)"
# The license texts of libelf, zstd and the C library, as the building
# machine has them; these are Fedora's directories. zlib's, which Fedora
# does not keep in a file, is in packaging/static-licenses.md.
STATIC_LICENSEDIRS ?= /usr/share/licenses/elfutils-libelf /usr/share/licenses/libzstd /usr/share/licenses/glibc

$(STATIC)/lacd: $(wildcard lacd/*.odin lacd/crosscheck/*.odin lacd/buildid/*.odin evidence/*.odin tpm/*.odin) $(BUILD)/lac.bpf.o $(LIBBPF_DEP)
	@mkdir -p $(STATIC)
	$(ODIN) build lacd -out:$@ -o:speed -vet -reloc-mode:static -extra-linker-flags:"$(STATIC_LDFLAGS) -lzstd"

$(STATIC)/lac: $(BUILD)/lac
	@mkdir -p $(STATIC)
	cp $< $@

$(STATIC)/lac-verify: $(wildcard verify/*.odin evidence/*.odin ekroots/*)
	@mkdir -p $(STATIC)
	$(ODIN) build verify -out:$@ -o:speed -vet $(STATIC_FLAGS)

$(STATIC)/lac-ek-fetch: $(wildcard ekfetch/*.odin evidence/*.odin tpm/*.odin)
	@mkdir -p $(STATIC)
	$(ODIN) build ekfetch -out:$@ -o:speed -vet $(STATIC_FLAGS)

# Tries the TPM checks on a real machine; see hwcheck/main.odin. Not
# installed: it is copied to the machine to be tried along with the rest.
$(BUILD)/lac-hwcheck: $(wildcard hwcheck/*.odin evidence/*.odin tpm/*.odin ekroots/*)
	@mkdir -p $(BUILD)
	$(ODIN) build hwcheck -out:$@ -o:speed -vet

$(BUILD)/poke: tests/fixtures/poke.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -o $@ $<

$(BUILD)/game: tests/fixtures/game.c client/lac_client.c client/lac_client.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -pthread -Iclient -o $@ tests/fixtures/game.c client/lac_client.c

$(BUILD)/reporter: tests/fixtures/reporter.c client/lac_client.c client/lac_client.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -Iclient -o $@ tests/fixtures/reporter.c client/lac_client.c

$(BUILD)/server: tests/fixtures/server.c client/lac_client.c client/lac_client.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -Iclient -o $@ tests/fixtures/server.c client/lac_client.c

$(BUILD)/libinject.so: tests/fixtures/inject.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -shared -fPIC -o $@ $<

# Its sections start at whole pages of the file, as in Wine's own DLLs, so
# that Wine maps it from the file; at the 512 bytes linkers use by default,
# Wine copies it into memory instead and it has no file to be hashed by.
$(BUILD)/wingame.exe: tests/fixtures/wingame.c
	@mkdir -p $(BUILD)
	$(MINGW_CC) -O2 -Wall -Werror -static -Wl,--file-alignment,4096 -o $@ $<

# Fails if the BPF object can read or write user memory.
check: $(BUILD)/lac.bpf.o
	tools/check-bpf-no-usermem $< $(LIBBPF_INCLUDEDIR)/bpf/bpf_helper_defs.h
	$(ODIN) test lacd/crosscheck -out:$(BUILD)/crosscheck-test -vet
	$(ODIN) test lacd/buildid -out:$(BUILD)/buildid-test -vet
	$(ODIN) test evidence -out:$(BUILD)/evidence-test -vet
	$(ODIN) test ekroots -out:$(BUILD)/ekroots-test -vet

# A source tarball that builds offline: the files git has, and the
# vmlinux.h made from VMLINUX_BTF. It has no third_party/libbpf, so it builds
# with LIBBPF=system.
dist: $(BUILD)/vmlinux.h
	rm -rf $(BUILD)/dist
	mkdir -p $(BUILD)/dist
	git archive --format=tar --prefix=lac-$(VERSION)/ HEAD | tar -x -C $(BUILD)/dist
	cp $(BUILD)/vmlinux.h $(BUILD)/dist/lac-$(VERSION)/bpf/vmlinux.h
	tar -C $(BUILD)/dist --sort=name --owner=0 --group=0 --numeric-owner \
		--mtime=@$$(git log -1 --format=%ct) -czf $(BUILD)/lac-$(VERSION).tar.gz lac-$(VERSION)
	@echo $(BUILD)/lac-$(VERSION).tar.gz

# A tarball of static programs, for machines LAC is not packaged for: what
# "make install" installs below PREFIX, with the programs linked statically
# and without debugging information, the licenses of what is linked into
# them, and the docs. It unpacks into
# PREFIX with its first directory stripped; see docs/installing.md.
DIST_BIN := lac-$(VERSION)-$(ARCH)
DIST_BIN_DIR := $(BUILD)/dist-bin/$(DIST_BIN)
dist-bin: $(STATIC)/lacd $(STATIC)/lac $(STATIC)/lac-verify $(STATIC)/lac-ek-fetch $(BUILD)/liblac_client.a
	rm -rf $(BUILD)/dist-bin
	$(MAKE) install PROGDIR=$(STATIC) DESTDIR=$(abspath $(BUILD))/dist-bin/stage
	mkdir -p $(DIST_BIN_DIR)
	cp -a $(BUILD)/dist-bin/stage$(PREFIX)/. $(DIST_BIN_DIR)
	strip --strip-debug $(DIST_BIN_DIR)/bin/*
	install -D -m 0644 LICENSE $(DIST_BIN_DIR)/share/licenses/lac/LICENSE
	install -D -m 0644 bpf/LICENSE $(DIST_BIN_DIR)/share/licenses/lac/bpf/LICENSE
	install -D -m 0644 client/LICENSE $(DIST_BIN_DIR)/share/licenses/lac/client/LICENSE
	install -D -m 0644 -t $(DIST_BIN_DIR)/share/licenses/lac/libbpf third_party/libbpf/LICENSE*
	install -D -m 0644 $$($(ODIN) root)/LICENSE $(DIST_BIN_DIR)/share/licenses/lac/odin/LICENSE
	install -D -m 0644 packaging/static-licenses.md $(DIST_BIN_DIR)/share/licenses/lac/README.md
	for d in $(STATIC_LICENSEDIRS); do \
		install -D -m 0644 -t $(DIST_BIN_DIR)/share/licenses/lac/$$(basename $$d) $$d/* || exit 1; \
	done
	install -D -m 0644 -t $(DIST_BIN_DIR)/share/doc/lac README.md
	install -D -m 0644 -t $(DIST_BIN_DIR)/share/doc/lac/docs docs/*.md
	tar -C $(BUILD)/dist-bin --sort=name --owner=0 --group=0 --numeric-owner \
		--mtime=@$$(git log -1 --format=%ct) -czf $(BUILD)/$(DIST_BIN).tar.gz $(DIST_BIN)
	@echo $(BUILD)/$(DIST_BIN).tar.gz

# Boots a throwaway VM and runs the end-to-end tests inside it as root.
vm-test: all
	if command -v semodule_link >/dev/null && [ -e /etc/selinux/config ]; then \
		$(MAKE) selinux-check || echo "the SELinux module does not fit this machine's policy; not testing it"; \
	fi
	tools/vmtest

# The same VM with systemd in charge of it, lacd installed and run as the
# service it is packaged as. See tools/vmtest for what that depends on.
vm-test-service: all
	if command -v semodule_link >/dev/null && [ -e /etc/selinux/config ]; then \
		$(MAKE) selinux-check || echo "the SELinux module does not fit this machine's policy; not testing it"; \
	fi
	rm -rf $(BUILD)/stage
	$(MAKE) install PREFIX=/usr DESTDIR=$(BUILD)/stage
	tools/vmtest service

# The same, with LAC installed from the Fedora packages instead of with make
# install: lac and lac-selinux from RPMDIR, where mock leaves them when they
# are built as packaging/rpm/README.md says. The guest is this machine's
# files, so the packages must install on its Fedora release. The SELinux
# module in lac-selinux is linked with this machine's policy here, as
# selinux-check does, since its scriptlets cannot load it in the guest.
RPMDIR ?= /var/lib/mock/fedora-44-x86_64/result
vm-test-rpm: all
	$(if $(wildcard $(RPMDIR)/lac-[0-9]*.$(ARCH).rpm),,$(error no lac package in RPMDIR=$(RPMDIR); see packaging/rpm/README.md))
	rm -rf $(BUILD)/rpms $(BUILD)/rpm-selinux
	mkdir -p $(BUILD)/rpms
	cp $(wildcard $(RPMDIR)/lac-[0-9]*.$(ARCH).rpm) $(wildcard $(RPMDIR)/lac-selinux-*.noarch.rpm) $(BUILD)/rpms/
	rm -rf $(BUILD)/selinux
	if command -v semodule_link >/dev/null && [ -e /etc/selinux/config ]; then \
		mkdir -p $(BUILD)/rpm-selinux && \
		rpm2cpio $(BUILD)/rpms/lac-selinux-*.noarch.rpm | cpio -i -d -u --quiet -D $(BUILD)/rpm-selinux '*/lac.pp' && \
		{ tools/selinux-link $$(find $(BUILD)/rpm-selinux -name lac.pp) $(BUILD)/selinux || \
			echo "the package's SELinux module does not fit this machine's policy; not testing it"; }; \
	fi
	tools/vmtest rpm

# lacd as a service with the SELinux module, where SELinux enforces and the
# files are labeled as on a real installation: a Fedora Cloud image in a
# throwaway VM. See tools/vmtest-selinux.
vm-test-selinux: all $(BUILD)/lac.pp
	rm -rf $(BUILD)/stage-selinux
	$(MAKE) install PREFIX=/usr DESTDIR=$(BUILD)/stage-selinux
	tools/vmtest-selinux $(BUILD)/stage-selinux

# The client library for a game's build to link, where its source is not
# compiled in.
$(BUILD)/liblac_client.a: client/lac_client.c client/lac_client.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -fPIC -c -o $(BUILD)/lac_client.o $<
	$(AR) rcs $@ $(BUILD)/lac_client.o

# The unit names lacd by where it is installed, so it is made anew each time.
install: $(PROGS) $(BUILD)/liblac_client.a
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/lacd.service.in > $(BUILD)/lacd.service
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/lac-ek-fetch.service.in > $(BUILD)/lac-ek-fetch.service
	install -D -m 0755 -t $(DESTDIR)$(BINDIR) $(PROGS)
	install -D -m 0644 -t $(DESTDIR)$(INCLUDEDIR) client/lac_client.h
	install -D -m 0644 -t $(DESTDIR)$(LIBDIR) $(BUILD)/liblac_client.a
	install -D -m 0644 -t $(DESTDIR)$(UNITDIR) $(BUILD)/lacd.service $(BUILD)/lac-ek-fetch.service packaging/lac-ek-fetch.timer
	if [ -e $(BUILD)/lac.pp ]; then install -D -m 0644 -t $(DESTDIR)$(SELINUXDIR) $(BUILD)/lac.pp; fi

# Removes the files "make install" puts there, given the same PREFIX and
# DESTDIR, and nothing else: not the directories, which others use too, and
# not what is in the running system, a started lacd or a loaded SELinux
# module. See docs/installing.md for those.
uninstall:
	rm -f $(DESTDIR)$(BINDIR)/lacd $(DESTDIR)$(BINDIR)/lac $(DESTDIR)$(BINDIR)/lac-verify $(DESTDIR)$(BINDIR)/lac-ek-fetch
	rm -f $(DESTDIR)$(INCLUDEDIR)/lac_client.h
	rm -f $(DESTDIR)$(LIBDIR)/liblac_client.a
	rm -f $(DESTDIR)$(UNITDIR)/lacd.service $(DESTDIR)$(UNITDIR)/lac-ek-fetch.service $(DESTDIR)$(UNITDIR)/lac-ek-fetch.timer
	rm -f $(DESTDIR)$(SELINUXDIR)/lac.pp

# The SELinux policy module; loaded with "semodule -i". Optional: lacd runs
# without it, in whatever domain the system gives a service.
selinux: $(BUILD)/lac.pp
$(BUILD)/lac.pp: packaging/selinux/lac.te packaging/selinux/lac.fc
	@mkdir -p $(BUILD)
	checkmodule -M -m -o $(BUILD)/lac.mod packaging/selinux/lac.te
	semodule_package -o $@ -m $(BUILD)/lac.mod -f packaging/selinux/lac.fc

# Checks that the module fits this machine's policy, without loading it.
selinux-check: $(BUILD)/lac.pp
	rm -rf $(BUILD)/selinux
	tools/selinux-link $< $(BUILD)/selinux

clean:
	rm -rf $(BUILD)
