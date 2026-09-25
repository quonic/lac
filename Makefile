# SPDX-License-Identifier: AGPL-3.0-or-later

BUILD      := build
LIBBPF_SRC := third_party/libbpf/src
LIBBPF_OUT := $(BUILD)/libbpf
LIBBPF_A   := $(LIBBPF_OUT)/libbpf.a

CLANG   ?= clang
BPFTOOL ?= bpftool
ODIN    ?= odin

BPF_ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

.PHONY: all check vm-test clean
all: $(BUILD)/lacd $(BUILD)/lac-verify $(BUILD)/poke $(BUILD)/game $(BUILD)/reporter $(BUILD)/libinject.so check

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

$(BUILD)/lacd: $(wildcard lacd/*.odin lacd/crosscheck/*.odin evidence/*.odin) $(BUILD)/lac.bpf.o $(LIBBPF_A)
	$(ODIN) build lacd -out:$@ -o:speed -vet

# Checks what lacd hands out; runs where the judging is done.
$(BUILD)/lac-verify: $(wildcard verify/*.odin evidence/*.odin)
	@mkdir -p $(BUILD)
	$(ODIN) build verify -out:$@ -o:speed -vet

$(BUILD)/poke: tests/fixtures/poke.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -o $@ $<

$(BUILD)/game: tests/fixtures/game.c client/lac_client.c client/lac_client.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -pthread -Iclient -o $@ tests/fixtures/game.c client/lac_client.c

$(BUILD)/reporter: tests/fixtures/reporter.c client/lac_client.c client/lac_client.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -Iclient -o $@ tests/fixtures/reporter.c client/lac_client.c

$(BUILD)/libinject.so: tests/fixtures/inject.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Werror -shared -fPIC -o $@ $<

# Fails if the BPF object can read or write user memory.
check: $(BUILD)/lac.bpf.o
	tools/check-bpf-no-usermem $<
	$(ODIN) test lacd/crosscheck -out:$(BUILD)/crosscheck-test -vet
	$(ODIN) test evidence -out:$(BUILD)/evidence-test -vet

# Boots a throwaway VM and runs the end-to-end tests inside it as root.
vm-test: all
	tools/vmtest

clean:
	rm -rf $(BUILD)
