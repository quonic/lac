# SPDX-License-Identifier: AGPL-3.0-or-later

BUILD      := build
LIBBPF_SRC := third_party/libbpf/src
LIBBPF_OUT := $(BUILD)/libbpf
LIBBPF_A   := $(LIBBPF_OUT)/libbpf.a

CLANG   ?= clang
BPFTOOL ?= bpftool
ODIN    ?= odin

BPF_ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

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

.PHONY: all check vm-test vm-test-service vm-test-selinux install uninstall selinux selinux-check clean
all: $(BUILD)/lacd $(BUILD)/lac $(BUILD)/lac-verify $(BUILD)/lac-hwcheck $(FIXTURES) check

# Static libbpf and its headers, from the pinned submodule. Built
# position-independent because Odin links executables as PIE.
$(LIBBPF_A): $(wildcard $(LIBBPF_SRC)/*.[ch]) $(LIBBPF_SRC)/Makefile
	@mkdir -p $(LIBBPF_OUT)
	$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1 \
		OBJDIR=$(abspath $(LIBBPF_OUT))/obj DESTDIR=$(abspath $(LIBBPF_OUT)) \
		INCLUDEDIR= LIBDIR= UAPIDIR= EXTRA_CFLAGS=-fPIC install

$(LIBBPF_SRC)/Makefile:
	git submodule update --init third_party/libbpf

# Kernel type definitions for the build machine. CO-RE relocations make the
# compiled object portable to other kernels.
$(BUILD)/vmlinux.h:
	@mkdir -p $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# -fms-extensions: recent kernels embed tagged structs anonymously, and
# vmlinux.h reproduces that; without the flag those members are dropped.
$(BUILD)/lac.bpf.o: bpf/lac.bpf.c bpf/lac_event.h $(BUILD)/vmlinux.h $(LIBBPF_A)
	$(CLANG) -g -O2 -Wall -Werror -target bpf -mcpu=v3 -D__TARGET_ARCH_$(BPF_ARCH) \
		-fms-extensions -Wno-microsoft-anon-tag \
		-I$(BUILD) -I$(LIBBPF_OUT) -Ibpf -c $< -o $(BUILD)/lac.bpf.unlinked.o
	$(BPFTOOL) gen object $@ $(BUILD)/lac.bpf.unlinked.o

$(BUILD)/lacd: $(wildcard lacd/*.odin lacd/crosscheck/*.odin lacd/buildid/*.odin evidence/*.odin tpm/*.odin) $(BUILD)/lac.bpf.o $(LIBBPF_A)
	$(ODIN) build lacd -out:$@ -o:speed -vet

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
	tools/check-bpf-no-usermem $<
	$(ODIN) test lacd/crosscheck -out:$(BUILD)/crosscheck-test -vet
	$(ODIN) test lacd/buildid -out:$(BUILD)/buildid-test -vet
	$(ODIN) test evidence -out:$(BUILD)/evidence-test -vet
	$(ODIN) test ekroots -out:$(BUILD)/ekroots-test -vet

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
install: $(BUILD)/lacd $(BUILD)/lac $(BUILD)/lac-verify $(BUILD)/liblac_client.a
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/lacd.service.in > $(BUILD)/lacd.service
	install -D -m 0755 -t $(DESTDIR)$(BINDIR) $(BUILD)/lacd $(BUILD)/lac $(BUILD)/lac-verify
	install -D -m 0644 -t $(DESTDIR)$(INCLUDEDIR) client/lac_client.h
	install -D -m 0644 -t $(DESTDIR)$(LIBDIR) $(BUILD)/liblac_client.a
	install -D -m 0644 -t $(DESTDIR)$(UNITDIR) $(BUILD)/lacd.service
	if [ -e $(BUILD)/lac.pp ]; then install -D -m 0644 -t $(DESTDIR)$(SELINUXDIR) $(BUILD)/lac.pp; fi

# Removes the files "make install" puts there, given the same PREFIX and
# DESTDIR, and nothing else: not the directories, which others use too, and
# not what is in the running system, a started lacd or a loaded SELinux
# module. See docs/installing.md for those.
uninstall:
	rm -f $(DESTDIR)$(BINDIR)/lacd $(DESTDIR)$(BINDIR)/lac $(DESTDIR)$(BINDIR)/lac-verify
	rm -f $(DESTDIR)$(INCLUDEDIR)/lac_client.h
	rm -f $(DESTDIR)$(LIBDIR)/liblac_client.a
	rm -f $(DESTDIR)$(UNITDIR)/lacd.service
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
