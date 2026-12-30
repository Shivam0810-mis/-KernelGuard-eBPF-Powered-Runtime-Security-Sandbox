
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include "event.h"

#ifndef KG_CGROUP_SUPPORTED
#define KG_CGROUP_SUPPORTED 0
#endif

#ifndef KG_PIDNS_DEV
#define KG_PIDNS_DEV 0
#endif

#ifndef KG_PIDNS_INO
#define KG_PIDNS_INO 0
#endif

struct kg_pidns_info
{
    u32 pid;
    u32 tgid;
};

/*
 * Get current process TGID in target PID namespace.
 */
static inline int get_target_namespace_pid(u32 *pid)
{
    struct kg_pidns_info info = {};

    int ret = bpf_get_ns_current_pid_tgid(
        KG_PIDNS_DEV,
        KG_PIDNS_INO,
        (struct bpf_pidns_info *)&info,
        sizeof(info));

    if (ret != 0)
        return ret;

    *pid = info.tgid;

    return 0;
}

BPF_HASH(target_pid, u32, u8, 1024);
BPF_HASH(target_cgroup, u64, u8, 1024);
BPF_ARRAY(cgroup_filter_enabled, u32, 1);

BPF_RINGBUF_OUTPUT(file_events, 1 << 12);

int trace_vfs_write(
    struct pt_regs *ctx,
    void *file,
    void *buf,
    unsigned long count)
{
    /*
     * Obtain namespace-visible PID.
     */
    u32 current_pid = 0;

    if (get_target_namespace_pid(&current_pid) != 0)
        return 0;

    /*
     * Apply target PID filtering.
     */
    u8 *allowed = target_pid.lookup(&current_pid);

    if (!allowed)
        return 0;

#if KG_CGROUP_SUPPORTED
    u32 filter_key = 0;
    u32 *filter_enabled = cgroup_filter_enabled.lookup(&filter_key);

    if (filter_enabled && *filter_enabled)
    {
        u64 current_cgroup_id = bpf_get_current_cgroup_id();

        u8 *cgroup_allowed =
            target_cgroup.lookup(&current_cgroup_id);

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

    bpf_get_current_comm(
        &e.hdr.comm,
        sizeof(e.hdr.comm));

    e.count = count;

    file_events.ringbuf_output( &e, sizeof(e), 0);
    return 0;
}