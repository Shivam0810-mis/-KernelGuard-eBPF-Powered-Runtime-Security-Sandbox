#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include "event.h"

#ifndef KG_CGROUP_SUPPORTED
#define KG_CGROUP_SUPPORTED 0
#endif

BPF_HASH(target_pid, u32, u8, 1024);
BPF_HASH(target_cgroup, u64, u8, 1024);
BPF_ARRAY(cgroup_filter_enabled, u32, 1);

BPF_RINGBUF_OUTPUT(file_events, 1 << 12);

int trace_vfs_write(struct pt_regs *ctx, void *file, void *buf, unsigned long count)
{
    u32 current_pid = bpf_get_current_pid_tgid() >> 32;
    u8 *allowed = target_pid.lookup(&current_pid);
    if (!allowed)
        return 0;

#if KG_CGROUP_SUPPORTED
    u32 filter_key = 0;
    u32 *filter_enabled = cgroup_filter_enabled.lookup(&filter_key);

    if (filter_enabled && *filter_enabled) {
        u64 current_cgroup_id = bpf_get_current_cgroup_id();
        u8 *cgroup_allowed = target_cgroup.lookup(&current_cgroup_id);

        if (!cgroup_allowed)
            return 0;
    }
#endif

    struct kg_file_write_event e = {};

    e.hdr.ts_ns = bpf_ktime_get_ns();
    e.hdr.pid = bpf_get_current_pid_tgid() >> 32;
    struct task_struct *task;
    struct task_struct *parent;

    task = (struct task_struct *)bpf_get_current_task();
    parent = task->real_parent;

    e.hdr.ppid = parent->tgid;	
    e.hdr.uid = bpf_get_current_uid_gid() & 0xffffffff;
    e.hdr.event_type = EVENT_FILE_WRITE;
    bpf_get_current_comm(&e.hdr.comm, sizeof(e.hdr.comm));
    e.count = count;

    file_events.ringbuf_output( &e, sizeof(e), 0);
    return 0;
}
