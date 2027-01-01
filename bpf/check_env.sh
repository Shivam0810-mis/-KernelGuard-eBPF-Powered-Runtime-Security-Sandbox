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

warning() {
    echo "[WARN] $1"
    warn=$((warn + 1))
}

config_enabled() {
    local option="$1"

    if [ -r /proc/config.gz ]; then
        zcat /proc/config.gz 2>/dev/null |
            grep -qx "${option}=y"
    elif [ -r "/boot/config-$(uname -r)" ]; then
        grep -qx "${option}=y" "/boot/config-$(uname -r)"
    else
        return 2
    fi
}

echo "=================================="
echo " KernelGuard Environment Checker"
echo "=================================="

echo "[INFO] Kernel: $(uname -r)"

# Kernel headers are useful for some BCC compilation paths,
# but their absence alone does not prove that BCC cannot load programs.
if [ -d "/lib/modules/$(uname -r)/build" ]; then
    echo "[ OK ] kernel headers present"
else
    warning "standard kernel headers unavailable; BCC load test is required"
fi

check "BTF available" test -f /sys/kernel/btf/vmlinux

check "cgroup v2 mounted" \
    test "$(stat -fc %T /sys/fs/cgroup)" = "cgroup2fs"

check "clang installed" command -v clang
check "python3 installed" command -v python3
check "bcc python binding" python3 -c "import bcc"

# Read kernel configuration from the available source.
for option in CONFIG_BPF CONFIG_BPF_SYSCALL CONFIG_BPF_LSM CONFIG_KPROBES; do
    if config_enabled "$option"; then
        echo "[ OK ] $option=y"
    else
        result=$?
        if [ "$result" -eq 2 ]; then
            warning "kernel configuration unavailable: $option"
        else
            echo "[FAIL] $option is not enabled"
            fail=$((fail + 1))
        fi
    fi
done

# CONFIG_BPF_LSM=y does not prove that BPF LSM is active.
if [ -r /sys/kernel/security/lsm ]; then
    if grep -qw bpf /sys/kernel/security/lsm; then
        echo "[ OK ] BPF LSM active"
    else
        warning "BPF LSM is not listed among active security modules"
    fi
else
    warning "BPF LSM runtime status unavailable (securityfs interface missing)"
fi

optional_check() {
    local name="$1"
    shift

    if "$@" >/dev/null 2>&1; then
        echo "[ OK ] $name"
    else
        warning "$name"
    fi
}

optional_check "kernel kallsyms readable" test -r /proc/kallsyms

optional_check "execve kprobe symbol available" \
    grep -Eq ' (__x64_sys_execve|sys_execve|__arm64_sys_execve)$' \
    /proc/kallsyms

if [ "$(id -u)" -eq 0 ]; then
    echo "[ OK ] running as root"
else
    warning "not root: BCC programs may need sudo"
fi

echo "=================================="
echo " Failures: $fail"
echo " Warnings: $warn"
echo "=================================="

if [ "$fail" -gt 0 ]; then
    echo "[FAIL] Environment has required checks failing"
    exit 1
fi

echo "[SUCCESS] Static environment checks passed"
echo "[INFO] Actual BPF compilation, loading and event capture must be verified separately."
exit 0
