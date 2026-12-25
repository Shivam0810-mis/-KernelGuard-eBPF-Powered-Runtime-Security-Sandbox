#include <uapi/linux/ptrace.h>
#include "event.h"

BPF_HASH(target_pid, u32, u8, 1024);

BPF_PERF_OUTPUT(file_events);

int trace_vfs_write(struct pt_regs *ctx, void *file, void *buf, unsigned long count)
{
    u32 current_pid = bpf_get_current_pid_tgid() >> 32;
    u8 *allowed = target_pid.lookup(&current_pid);
    if (!allowed)
        return 0;

    struct kg_file_write_event e = {};

    e.hdr.ts_ns = bpf_ktime_get_ns();
    e.hdr.pid = bpf_get_current_pid_tgid() >> 32;
    e.hdr.uid = bpf_get_current_uid_gid() & 0xffffffff;
    e.hdr.event_type = EVENT_FILE_WRITE;
    bpf_get_current_comm(&e.hdr.comm, sizeof(e.hdr.comm));
    e.count = count;

    file_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
