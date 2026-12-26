# eBPF Development Prerequisites

Verified on the development VM. Run `bpf/check_env.sh` to repeat these checks.

| Item | Value |
|------|-------|
| OS | Ubuntu 26.04.1 LTS (Resolute Raccoon) |
| Kernel | 7.0.0-48-generic |
| clang | 21.1.8 |
| gcc | 15.2.0 |
| Python | 3.14.4 |
| BCC | 0.35.0 (`python3-bpfcc`, `libbpfcc-dev`, `bpfcc-tools`) |
| Kernel headers | present at `/lib/modules/$(uname -r)/build` |
| BTF | `/sys/kernel/btf/vmlinux` present |
| cgroup | v2 (`cgroup2fs`) |
| LSM | `bpf` active |

Kernel config (`/boot/config-$(uname -r)`):
- CONFIG_BPF=y
- CONFIG_BPF_SYSCALL=y
- CONFIG_BPF_LSM=y
- CONFIG_KPROBES=y

## Notes
- The VM runs as a normal user (uid 1000). BCC programs must be started with `sudo`.
- Install command used:

```bash
sudo apt install -y build-essential clang llvm git python3-pip \
  bpfcc-tools python3-bpfcc libbpfcc-dev linux-headers-$(uname -r)
```
## Cgroup-based Event Scoping

KernelGuard supports optional cgroup v2 event filtering.

- The BPF programs use `bpf_get_current_cgroup_id()` to identify the
  current process cgroup.
- The userspace verifier obtains the cgroup v2 directory inode and
  configures the target cgroup allowlist.
- PID filtering remains mandatory.
- When cgroup filtering is enabled, both PID and cgroup allowlists
  must match for an event to be reported.
- If the helper is unavailable, the programs compile with
  `KG_CGROUP_SUPPORTED=0` and retain PID-only filtering.

Cgroup filtering was tested on the development VM using kernel
7.0.0-48-generic and cgroup v2.
