# Build trong máy ảo ebpf-lab: make -C agent
BPFTOOL := $(firstword $(wildcard /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool) bpftool)
ARCH    := $(shell uname -m | sed 's/aarch64/arm64/;s/x86_64/x86/')
BUILD   := build
BPF_CFLAGS := -g -O2 -Wall -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) -I$(BUILD) -Ibpf
CFLAGS := -g -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -I$(BUILD) -Ibpf -Isrc
SRCS   := src/main.c src/canary.c src/alert.c

all: $(BUILD)/shield-agent

$(BUILD):
	mkdir -p $@

$(BUILD)/vmlinux.h: | $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BUILD)/shield.bpf.o: bpf/shield.bpf.c bpf/common.h $(BUILD)/vmlinux.h
	clang $(BPF_CFLAGS) -c $< -o $@

# Nạp thử để verifier kiểm tra (không gắn hook)
verify: $(BUILD)/shield.bpf.o
	mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
	sudo rm -rf /sys/fs/bpf/shield_verify
	sudo $(BPFTOOL) prog loadall $< /sys/fs/bpf/shield_verify
	sudo rm -rf /sys/fs/bpf/shield_verify
	@echo "OK: verifier chap nhan"

clean:
	rm -rf $(BUILD)

.DELETE_ON_ERROR:
.PHONY: all verify clean

$(BUILD)/shield.skel.h: $(BUILD)/shield.bpf.o
	$(BPFTOOL) gen skeleton $< name shield > $@

$(BUILD)/shield-agent: $(SRCS) src/canary.h src/alert.h bpf/common.h $(BUILD)/shield.skel.h
	$(CC) $(CFLAGS) $(SRCS) -o $@ -lbpf -lelf -lz