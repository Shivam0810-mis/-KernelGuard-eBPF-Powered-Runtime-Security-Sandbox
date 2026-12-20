#include <linux/sched.h>

#define EVENT_EXEC 1

struct event_t {
    u64 ts_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 event_type;
    char comm[16];
    char filename[256];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct event_t e = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e.ts_ns = bpf_ktime_get_ns();
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.ppid = task->real_parent->tgid;
    e.uid = bpf_get_current_uid_gid() & 0xffffffff;
    e.event_type = EVENT_EXEC;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    bpf_probe_read_user_str(&e.filename, sizeof(e.filename), args->filename);

    events.perf_submit(args, &e, sizeof(e));
    return 0;
}
