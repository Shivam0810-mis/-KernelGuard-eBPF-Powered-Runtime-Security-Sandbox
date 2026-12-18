#!/usr/bin/env bash
# Verify Linux prerequisites for KernelGuard eBPF development.
set -u
fail=0
check() {
    local name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "[ OK ] $name"
    else
        echo "[FAIL] $name"
        fail=1
    fi
}
check "kernel headers present"  test -d "/lib/modules/$(uname -r)/build"
check "BTF available"           test -f /sys/kernel/btf/vmlinux
check "cgroup v2 mounted"       test "$(stat -fc %T /sys/fs/cgroup)" = "cgroup2fs"
check "BPF LSM active"          grep -q "bpf" /sys/kernel/security/lsm
check "clang installed"         command -v clang
check "python3 installed"       command -v python3
check "bcc python binding"      python3 -c "import bcc"
check "CONFIG_BPF_SYSCALL=y"    grep -q "^CONFIG_BPF_SYSCALL=y" "/boot/config-$(uname -r)"
check "CONFIG_BPF_LSM=y"        grep -q "^CONFIG_BPF_LSM=y" "/boot/config-$(uname -r)"
check "CONFIG_KPROBES=y"        grep -q "^CONFIG_KPROBES=y" "/boot/config-$(uname -r)"
if [ "$(id -u)" -eq 0 ]; then
    echo "[ OK ] running as root"
else
    echo "[INFO] not root: BCC programs need sudo"
fi
exit $fail
