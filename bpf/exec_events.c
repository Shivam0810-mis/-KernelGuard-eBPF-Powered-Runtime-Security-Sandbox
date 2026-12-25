#include <linux/sched.h>
#include "event.h"

BPF_HASH(target_pid, u32, u8, 1024);

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    u32 current_pid = bpf_get_current_pid_tgid() >> 32;
    u8 *allowed = target_pid.lookup(&current_pid);
    if (!allowed)
        return 0;

    struct kg_exec_event e = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e.hdr.ts_ns = bpf_ktime_get_ns();
    e.hdr.pid = bpf_get_current_pid_tgid() >> 32;
    e.hdr.ppid = task->real_parent->tgid;
    e.hdr.uid = bpf_get_current_uid_gid() & 0xffffffff;
    e.hdr.event_type = EVENT_EXEC;
    bpf_get_current_comm(&e.hdr.comm, sizeof(e.hdr.comm));
    bpf_probe_read_user_str(&e.filename, sizeof(e.filename), args->filename);

    events.perf_submit(args, &e, sizeof(e));
    return 0;
}
