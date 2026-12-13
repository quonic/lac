# SPDX-License-Identifier: AGPL-3.0-or-later

BUILD      := build
LIBBPF_SRC := third_party/libbpf/src
LIBBPF_OUT := $(BUILD)/libbpf
LIBBPF_A   := $(LIBBPF_OUT)/libbpf.a

CLANG   ?= clang
BPFTOOL ?= bpftool
ODIN    ?= odin

BPF_ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

# The programs hold the paths of their source, in their debugging information
# and, in Odin's, where a panic was raised. They are given relative to this
# directory, and Odin's own source as odin/, so that what is built does not
# depend on where the tree or Odin are.
PREFIX_MAP := -ffile-prefix-map=$(CURDIR)=.
ODIN_MAP    = -path-prefix-map:$(CURDIR)=. -path-prefix-map:$(patsubst %/,%,$(shell $(ODIN) root))=odin
# The programs are built with -no-rpath: Odin otherwise has them look for
# shared libraries beside themselves ($ORIGIN), and they load none from there.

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
# Where "make install-docs" puts the docs, below DESTDIR.
DOCDIR     ?= $(PREFIX)/share/doc/lac

# The docs that are installed: the README, everything it and the docs link
# to, and nothing else. They keep their places relative to each other, so
# that the links between them work where they are installed.
DOCS := README.md $(wildcard docs/*.md) $(wildcard docs/schema/*.json) packaging/rpm/README.md

FIXTURES := $(BUILD)/poke $(BUILD)/game $(BUILD)/reporter $(BUILD)/server $(BUILD)/changing $(BUILD)/libinject.so \
	$(BUILD)/schema-check

# The Windows program the tests run under Wine, built only where a MinGW
# cross compiler is installed.
MINGW_CC ?= x86_64-w64-mingw32-gcc
ifneq ($(shell command -v $(MINGW_CC) 2>/dev/null),)
FIXTURES += $(BUILD)/wingame.exe
endif

.PHONY: all build fixtures check vm-test vm-test-service vm-test-rpm vm-test-selinux install install-docs uninstall selinux selinux-check dist dist-bin clean
all: build $(BUILD)/lac-hwcheck fixtures check

# What "make install" installs, and nothing else.
build: $(BUILD)/lacd $(BUILD)/lac $(BUILD)/lac-verify $(BUILD)/lac-ek-fetch $(BUILD)/liblac_client.a

# The stand-ins the VM tests run, and what checks their output.
fixtures: $(FIXTURES)

# Static libbpf and its headers, from the pinned submodule. Built
# position-independent because Odin links executables as PIE.
$(LIBBPF_A): $(wildcard $(LIBBPF_SRC)/*.[ch]) $(LIBBPF_SRC)/Makefile
	@mkdir -p $(LIBBPF_OUT)
	$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1 \
		OBJDIR=$(abspath $(LIBBPF_OUT))/obj DESTDIR=$(abspath $(LIBBPF_OUT)) \
		INCLUDEDIR= LIBDIR= UAPIDIR= EXTRA_CFLAGS="-fPIC $(PREFIX_MAP)" install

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
		-fms-extensions -Wno-microsoft-anon-tag $(BPF_CFLAGS) $(PREFIX_MAP) \
		-I$(BUILD) -I$(LIBBPF_INCLUDEDIR) -Ibpf -c $< -o $(BUILD)/lac.bpf.unlinked.o
	$(BPFTOOL) gen object $@ $(BUILD)/lac.bpf.unlinked.o

$(BUILD)/lacd: $(wildcard lacd/*.odin lacd/crosscheck/*.odin lacd/buildid/*.odin evidence/*.odin tpm/*.odin) $(BUILD)/lac.bpf.o $(LIBBPF_DEP)
	$(ODIN) build lacd -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP) $(LACD_FLAGS)

# The client as a program. Without a C library and linked statically, so
# that it also runs inside a container that has other libraries.
$(BUILD)/lac: $(wildcard client/lac/*.odin)
	@mkdir -p $(BUILD)
	$(ODIN) build client/lac -out:$@ -o:size -vet -no-rpath $(ODIN_MAP) -no-crt -no-thread-local \
		-default-to-nil-allocator -reloc-mode:static -extra-linker-flags:"-static"

# Checks what lacd hands out; runs where the judging is done.
$(BUILD)/lac-verify: $(wildcard verify/*.odin evidence/*.odin ekroots/*)
	@mkdir -p $(BUILD)
	$(ODIN) build verify -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP)

# Fetches the EK certificates of a TPM that holds none, for lacd to send;
# see ekfetch/main.odin.
$(BUILD)/lac-ek-fetch: $(wildcard ekfetch/*.odin evidence/*.odin tpm/*.odin)
	@mkdir -p $(BUILD)
	$(ODIN) build ekfetch -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP)

# The same programs linked statically, for "make dist-bin": with the bundled
# libbpf, and libelf, zlib, zstd and the C library from their static
# libraries, looked for first in STATIC_LIBDIR if it is set. lac already is.
# They are static PIE, loaded at a random address as the dynamic ones are,
# so every static library linked in must be built position-independent
# (the bundled libbpf is; see docs/building.md for libelf).
# libelf uses zstd, and Odin names zstd to the linker before libelf, so lacd
# names it again after.
ifneq ($(filter dist-bin $(STATIC)/%,$(MAKECMDGOALS)),)
ifneq ($(LIBBPF),bundled)
$(error make dist-bin links the bundled libbpf; leave LIBBPF unset)
endif
endif
STATIC_LIBDIR ?=
STATIC_LDFLAGS := -static-pie$(if $(STATIC_LIBDIR), -L$(abspath $(STATIC_LIBDIR)))
STATIC_FLAGS   := -extra-linker-flags:"$(STATIC_LDFLAGS)"
# The license texts of libelf, zstd and the C library, as the building
# machine has them; these are Fedora's directories. zlib's, which Fedora
# does not keep in a file, is in packaging/static-licenses.md.
STATIC_LICENSEDIRS ?= /usr/share/licenses/elfutils-libelf /usr/share/licenses/libzstd /usr/share/licenses/glibc

$(STATIC)/lacd: $(wildcard lacd/*.odin lacd/crosscheck/*.odin lacd/buildid/*.odin evidence/*.odin tpm/*.odin) $(BUILD)/lac.bpf.o $(LIBBPF_DEP)
	@mkdir -p $(STATIC)
	$(ODIN) build lacd -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP) -extra-linker-flags:"$(STATIC_LDFLAGS) -lzstd"

$(STATIC)/lac: $(BUILD)/lac
	@mkdir -p $(STATIC)
	cp $< $@

$(STATIC)/lac-verify: $(wildcard verify/*.odin evidence/*.odin ekroots/*)
	@mkdir -p $(STATIC)
	$(ODIN) build verify -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP) $(STATIC_FLAGS)

$(STATIC)/lac-ek-fetch: $(wildcard ekfetch/*.odin evidence/*.odin tpm/*.odin)
	@mkdir -p $(STATIC)
	$(ODIN) build ekfetch -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP) $(STATIC_FLAGS)

# Tries the TPM checks on a real machine; see hwcheck/main.odin. Not
# installed: it is copied to the machine to be tried along with the rest.
$(BUILD)/lac-hwcheck: $(wildcard hwcheck/*.odin evidence/*.odin tpm/*.odin ekroots/*)
	@mkdir -p $(BUILD)
	$(ODIN) build hwcheck -out:$@ -o:speed -vet -no-rpath $(ODIN_MAP)

# Checks what the VM tests saw printed against docs/schema; see
# tools/schema. Not installed.
$(BUILD)/schema-check: $(wildcard tools/schema-check/*.odin tools/schema/*.odin)
	@mkdir -p $(BUILD)
	$(ODIN) build tools/schema-check -out:$@ -vet -no-rpath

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

$(BUILD)/changing: tests/fixtures/changing.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -o $@ $<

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
	$(ODIN) test tools/schema -out:$(BUILD)/schema-test -vet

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
# PREFIX with its first directory stripped; see docs/installing.md. Beside
# it, its SHA-256 in the form "sha256sum -c" reads.
#
# DIST_SELINUX says whether it holds the SELinux module, build/lac.pp, made
# as "make selinux" makes it (that is, again only if its sources changed):
# "yes" by default where checkmodule and semodule_package are installed.
# "no" leaves it out even if build/lac.pp is there, and the directories
# make install made for it with it.
DIST_SELINUX ?= $(if $(shell command -v checkmodule && command -v semodule_package),yes,no)
ifeq ($(filter yes no,$(DIST_SELINUX)),)
$(error DIST_SELINUX must be "yes" or "no")
endif
DIST_BIN := lac-$(VERSION)-$(ARCH)
DIST_BIN_DIR := $(BUILD)/dist-bin/$(DIST_BIN)
DIST_BIN_STAGE := $(abspath $(BUILD))/dist-bin/stage
dist-bin: $(STATIC)/lacd $(STATIC)/lac $(STATIC)/lac-verify $(STATIC)/lac-ek-fetch $(BUILD)/liblac_client.a $(if $(filter yes,$(DIST_SELINUX)),$(BUILD)/lac.pp)
	rm -rf $(BUILD)/dist-bin
	$(MAKE) install PROGDIR=$(STATIC) DESTDIR=$(DIST_BIN_STAGE)
	stray=$$(find $(DIST_BIN_STAGE) -path '$(DIST_BIN_STAGE)$(PREFIX)' -prune -o ! -type d -print); \
	if [ -n "$$stray" ]; then \
		echo "make dist-bin: these are outside PREFIX=$(PREFIX), and the tarball holds only what is below it:" >&2; \
		echo "$$stray" | sed 's|^$(DIST_BIN_STAGE)|  |' >&2; \
		exit 1; \
	fi
	$(if $(filter no,$(DIST_SELINUX)),rm -f $(DIST_BIN_STAGE)$(SELINUXDIR)/lac.pp && \
		find $(DIST_BIN_STAGE)$(PREFIX) -mindepth 1 -depth -type d -empty -delete)
	mkdir -p $(DIST_BIN_DIR)
	cp -a $(DIST_BIN_STAGE)$(PREFIX)/. $(DIST_BIN_DIR)
	strip --strip-debug $(DIST_BIN_DIR)/bin/*
	install -D -m 0644 LICENSE $(DIST_BIN_DIR)/share/licenses/lac/LICENSE
	install -D -m 0644 bpf/LICENSE $(DIST_BIN_DIR)/share/licenses/lac/bpf/LICENSE
	install -D -m 0644 client/LICENSE $(DIST_BIN_DIR)/share/licenses/lac/client/LICENSE
	install -D -m 0644 -t $(DIST_BIN_DIR)/share/licenses/lac/libbpf third_party/libbpf/LICENSE*
	install -D -m 0644 -t $(DIST_BIN_DIR)/share/licenses/lac/odin $$($(ODIN) root)/LICENSE \
		$$($(ODIN) root)/base/runtime/LICENSE-compiler-rt.txt $$($(ODIN) root)/core/compress/deflate/LICENSE-zlib-ng.md
	sed -n '/UNICODE LICENSE V3/,/authorization of the copyright holder\./{s/^\t//;p}' \
		$$($(ODIN) root)/core/unicode/generated.odin >$(DIST_BIN_DIR)/share/licenses/lac/odin/LICENSE-unicode.txt
	tail -n 1 $(DIST_BIN_DIR)/share/licenses/lac/odin/LICENSE-unicode.txt | grep -q 'authorization of the copyright holder\.'
	chmod 0644 $(DIST_BIN_DIR)/share/licenses/lac/odin/LICENSE-unicode.txt
	install -D -m 0644 packaging/LICENSE-go.txt $(DIST_BIN_DIR)/share/licenses/lac/odin/LICENSE-go.txt
	install -D -m 0644 packaging/static-licenses.md $(DIST_BIN_DIR)/share/licenses/lac/README.md
	for d in $(STATIC_LICENSEDIRS); do \
		install -D -m 0644 -t $(DIST_BIN_DIR)/share/licenses/lac/$$(basename $$d) $$d/* || exit 1; \
	done
	$(MAKE) install-docs DESTDIR= DOCDIR=$(abspath $(DIST_BIN_DIR))/share/doc/lac
	tar -C $(BUILD)/dist-bin --sort=name --owner=0 --group=0 --numeric-owner \
		--mtime=@$$(git log -1 --format=%ct) -cf - $(DIST_BIN) | gzip -n >$(BUILD)/$(DIST_BIN).tar.gz
	cd $(BUILD) && sha256sum $(DIST_BIN).tar.gz >$(DIST_BIN).tar.gz.sha256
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
# files, so the packages must be for its Fedora release, which RPMDIR names
# by default. The SELinux module in lac-selinux is linked with this
# machine's policy here, as selinux-check does, since its scriptlets cannot
# load it in the guest. RPMDIR is looked at before anything is built.
RPMDIR ?= /var/lib/mock/fedora-$(shell rpm -E %fedora 2>/dev/null)-$(ARCH)/result
ifneq ($(filter vm-test-rpm,$(MAKECMDGOALS)),)
RPM_LAC     := $(wildcard $(RPMDIR)/lac-[0-9]*.$(ARCH).rpm)
RPM_SELINUX := $(wildcard $(RPMDIR)/lac-selinux-[0-9]*.noarch.rpm)
ifeq ($(RPM_LAC),)
$(error RPMDIR=$(RPMDIR) holds no lac package, lac-<version>.$(ARCH).rpm; build it as packaging/rpm/README.md says, or name its directory with RPMDIR)
endif
ifneq ($(words $(RPM_LAC)),1)
$(error RPMDIR=$(RPMDIR) holds more than one lac package ($(notdir $(RPM_LAC))); leave one there, or name another directory with RPMDIR)
endif
ifeq ($(RPM_SELINUX),)
$(error RPMDIR=$(RPMDIR) holds no lac-selinux package, lac-selinux-<version>.noarch.rpm; mock builds it along with lac)
endif
ifneq ($(words $(RPM_SELINUX)),1)
$(error RPMDIR=$(RPMDIR) holds more than one lac-selinux package ($(notdir $(RPM_SELINUX))); leave one there, or name another directory with RPMDIR)
endif
endif
vm-test-rpm: all
	rm -rf $(BUILD)/rpms $(BUILD)/rpm-selinux
	mkdir -p $(BUILD)/rpms
	cp $(RPM_LAC) $(RPM_SELINUX) $(BUILD)/rpms/
	rm -rf $(BUILD)/selinux
	if command -v semodule_link >/dev/null && [ -e /etc/selinux/config ]; then \
		{ mkdir -p $(BUILD)/rpm-selinux && \
		rpm2cpio $(BUILD)/rpms/lac-selinux-*.noarch.rpm >$(BUILD)/rpm-selinux/payload.cpio && \
		cpio -i -d -u --quiet -D $(BUILD)/rpm-selinux '*/lac.pp' <$(BUILD)/rpm-selinux/payload.cpio && \
		pp=$$(find $(BUILD)/rpm-selinux -name lac.pp) && [ -n "$$pp" ]; } || \
		{ echo "make vm-test-rpm: could not take lac.pp out of $(notdir $(RPM_SELINUX))" >&2; exit 1; }; \
		tools/selinux-link $$pp $(BUILD)/selinux || \
			echo "the package's SELinux module does not fit this machine's policy; not testing it"; \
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
	$(CC) -O2 -Wall -Werror -fPIC $(PREFIX_MAP) -c -o $(BUILD)/lac_client.o $<
	rm -f $@
	$(AR) rcsD $@ $(BUILD)/lac_client.o

# The unit names lacd by where it is installed, so it is made anew each time.
install: $(PROGS) $(BUILD)/liblac_client.a
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/lacd.service.in > $(BUILD)/lacd.service
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/lac-ek-fetch.service.in > $(BUILD)/lac-ek-fetch.service
	install -D -m 0755 -t $(DESTDIR)$(BINDIR) $(PROGS)
	install -D -m 0644 -t $(DESTDIR)$(INCLUDEDIR) client/lac_client.h
	install -D -m 0644 -t $(DESTDIR)$(LIBDIR) $(BUILD)/liblac_client.a
	install -D -m 0644 -t $(DESTDIR)$(UNITDIR) $(BUILD)/lacd.service $(BUILD)/lac-ek-fetch.service packaging/lac-ek-fetch.timer
	if [ -e $(BUILD)/lac.pp ]; then install -D -m 0644 -t $(DESTDIR)$(SELINUXDIR) $(BUILD)/lac.pp; fi

# The docs, for the tarball of static programs and the Fedora package;
# "make install" leaves them out.
install-docs:
	for f in $(DOCS); do install -D -m 0644 $$f $(DESTDIR)$(DOCDIR)/$$f || exit 1; done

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
