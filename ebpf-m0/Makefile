# Lấy bpftool thật, tránh script bọc của Ubuntu đòi đúng phiên bản nhân
BPFTOOL := $(firstword $(wildcard /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool) bpftool)
ARCH := $(shell uname -m | sed 's/aarch64/arm64/;s/x86_64/x86/')

all: m0

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

m0.bpf.o: m0.bpf.c vmlinux.h
	clang -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

m0.skel.h: m0.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

m0: m0.c m0.skel.h
	$(CC) -g -O2 -Wall -Wextra $< -o $@ -lbpf -lelf -lz

clean:
	rm -f m0 m0.bpf.o m0.skel.h vmlinux.h

.DELETE_ON_ERROR:
.PHONY: all clean