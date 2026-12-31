#!/usr/bin/env bash

# KernelGuard eBPF environment and compatibility checker

set -u

fail=0
warn=0

check() {
    local name="$1"
    shift

    if "$@" >/dev/null 2>&1; then
        echo "[ OK ] $name"
    else
        echo "[FAIL] $name"
        fail=$((fail + 1))
    fi
}

optional_check() {
    local name="$1"
    shift

    if "$@" >/dev/null 2>&1; then
        echo "[ OK ] $name"
    else
        echo "[WARN] $name"
        warn=$((warn + 1))
    fi
}

echo "=================================="
echo " KernelGuard Environment Checker"
echo "=================================="

# Kernel information
echo "[INFO] Kernel: $(uname -r)"

check "kernel headers present" \
    test -d "/lib/modules/$(uname -r)/build"

check "BTF available" \
    test -f /sys/kernel/btf/vmlinux

check "cgroup v2 mounted" \
    test "$(stat -fc %T /sys/fs/cgroup)" = "cgroup2fs"

check "BPF LSM active" \
    grep -q "bpf" /sys/kernel/security/lsm

check "clang installed" \
    command -v clang

check "python3 installed" \
    command -v python3

check "bcc python binding" \
    python3 -c "import bcc"

check "CONFIG_BPF_SYSCALL=y" \
    grep -q "^CONFIG_BPF_SYSCALL=y" \
    "/boot/config-$(uname -r)"

check "CONFIG_BPF_LSM=y" \
    grep -q "^CONFIG_BPF_LSM=y" \
    "/boot/config-$(uname -r)"

check "CONFIG_KPROBES=y" \
    grep -q "^CONFIG_KPROBES=y" \
    "/boot/config-$(uname -r)"

# Kernel symbol availability
optional_check "kernel kallsyms readable" \
    test -r /proc/kallsyms

optional_check "execve kprobe symbol available" \
    grep -Eq ' (__x64_sys_execve|sys_execve|__arm64_sys_execve)$' \
    /proc/kallsyms

# Privilege check
if [ "$(id -u)" -eq 0 ]; then
    echo "[ OK ] running as root"
else
    echo "[WARN] not root: BCC programs may need sudo"
    warn=$((warn + 1))
fi

echo "=================================="
echo " Failures: $fail"
echo " Warnings: $warn"
echo "=================================="

if [ "$fail" -gt 0 ]; then
    echo "[FAIL] Environment is not ready"
    exit 1
fi

echo "[SUCCESS] Environment checks passed"
exit 0
