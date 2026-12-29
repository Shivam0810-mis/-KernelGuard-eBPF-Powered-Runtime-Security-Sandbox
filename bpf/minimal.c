#include <uapi/linux/ptrace.h>

BPF_ARRAY(exec_count, u64, 1);

int on_exec(struct pt_regs *ctx)
{
    int key = 0;
    u64 *val = exec_count.lookup(&key);
    if (val)
        __sync_fetch_and_add(val, 1);
    return 0;
}
