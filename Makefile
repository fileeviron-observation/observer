# SPDX-FileCopyrightText: 2026 Vladimir Lazov
# SPDX-License-Identifier: Apache-2.0
CLANG   := clang
CC      := gcc
BPFTOOL := bpftool

BPF_CFLAGS := \
    -target bpf \
    -D__TARGET_ARCH_x86 \
    -I/usr/include/x86_64-linux-gnu \
    -I. \
    -O2 -g \
    -Wall

# make WERROR=1 turns userspace compiler warnings into errors (off by default).
WERROR  ?=

CFLAGS  := -O2 -g -Wall -I. -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong
ifeq ($(WERROR),1)
CFLAGS  += -Werror
endif
LDFLAGS := -lbpf -lelf -lz -Wl,-z,relro -Wl,-z,now

all: fileeviron

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	test -s $@.tmp
	mv $@.tmp $@

fileeviron.bpf.o: fileeviron.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

fileeviron.skel.h: fileeviron.bpf.o
	$(BPFTOOL) gen skeleton $< > $@.tmp
	mv $@.tmp $@

fileeviron: fileeviron.c fileeviron.skel.h
	$(CC) $(CFLAGS) -o $@ fileeviron.c $(LDFLAGS)

check:
	@echo -n "root:    "; [ "$$(id -u)" = "0" ] && echo "yes" || echo "no"
	@echo -n "clang:   "; which clang  > /dev/null 2>&1 && echo "yes" || echo "no"
	@echo -n "bpftool: "; which bpftool > /dev/null 2>&1 && echo "yes" || echo "no"
	@echo -n "BTF:     "; [ -f /sys/kernel/btf/vmlinux ] && echo "yes" || echo "no"

clean:
	rm -f fileeviron.bpf.o fileeviron fileeviron.skel.h fileeviron.skel.h.tmp vmlinux.h vmlinux.h.tmp

.PHONY: all clean check
