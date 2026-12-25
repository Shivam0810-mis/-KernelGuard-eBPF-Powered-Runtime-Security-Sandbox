#include <uapi/linux/ptrace.h>
#include "event.h"

BPF_HASH(target_pid, u32, u8, 1024);

BPF_PERF_OUTPUT(connect_events);

int trace_tcp_connect(struct pt_regs *ctx, void *sk)
{
    u32 current_pid = bpf_get_current_pid_tgid() >> 32;
    u8 *allowed = target_pid.lookup(&current_pid);
    if (!allowed)
        return 0;

    struct kg_connect_event e = {};

    u16 family = 0;
    u16 dport = 0;
    u32 daddr = 0;

    // tcp_v4_connect() ka second argument: struct sockaddr *uaddr
    void *uaddr = (void *)PT_REGS_PARM2(ctx);

    e.hdr.ts_ns = bpf_ktime_get_ns();
    e.hdr.pid = bpf_get_current_pid_tgid() >> 32;
    e.hdr.uid = bpf_get_current_uid_gid() & 0xffffffff;
    e.hdr.event_type = EVENT_CONNECT;

    bpf_get_current_comm(&e.hdr.comm, sizeof(e.hdr.comm));

    // sockaddr_in layout:
    // sin_family: offset 0
    // sin_port:   offset 2
    // sin_addr:   offset 4

    bpf_probe_read_kernel(&family, sizeof(family), (char *)uaddr);
    bpf_probe_read_kernel(&dport, sizeof(dport), (char *)uaddr + 2);
    bpf_probe_read_kernel(&daddr, sizeof(daddr), (char *)uaddr + 4);

    e.family = family;
    e.dport = dport;
    e.daddr = daddr;

    connect_events.perf_submit(ctx, &e, sizeof(e));

    return 0;
}
