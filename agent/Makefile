# Build cho eBPF Ransomware Shield. Chạy trong máy ảo ebpf-lab: make -C agent
BPFTOOL := $(firstword $(wildcard /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool) bpftool)
BUILD   := build

all: check-headers

$(BUILD):
	mkdir -p $@

$(BUILD)/vmlinux.h: | $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# common.h phải biên dịch được ở cả phía nhân lẫn user-space
check-headers: $(BUILD)/vmlinux.h bpf/common.h
	printf '#include "vmlinux.h"\n#include "common.h"\n' | clang -Wno-missing-declarations -target bpf -I$(BUILD) -Ibpf -x c -c - -o $(BUILD)/common_bpf.o
	printf '#include "common.h"\n' | $(CC) -Wall -Werror -Ibpf -x c -c - -o $(BUILD)/common_user.o
	@echo "OK: common.h hop le"

clean:
	rm -rf $(BUILD)

.DELETE_ON_ERROR:
.PHONY: all check-headers clean