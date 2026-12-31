
#include <uapi/linux/ptrace.h>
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
BPF_HASH(network_policy, struct kg_network_policy_key, u32, 1024);

BPF_RINGBUF_OUTPUT(connect_events, 1 << 12);

int trace_tcp_connect(struct pt_regs *ctx, void *sk)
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

    struct kg_connect_event e = {};

    u16 family = 0;
    u16 dport = 0;
    u32 daddr = 0;

    /*
     * tcp_v4_connect second argument:
     * struct sockaddr *uaddr
     */
    void *uaddr = (void *)PT_REGS_PARM2(ctx);

    e.hdr.ts_ns = bpf_ktime_get_ns();

    /*
     * Store namespace-visible PID.
     */
    e.hdr.pid = current_pid;

    e.hdr.uid = bpf_get_current_uid_gid() & 0xffffffff;
    e.hdr.event_type = EVENT_CONNECT;

    bpf_get_current_comm(
        &e.hdr.comm,
        sizeof(e.hdr.comm));

    /*
     * sockaddr_in layout:
     * sin_family: offset 0
     * sin_port:   offset 2
     * sin_addr:   offset 4
     *
     * tcp_v4_connect receives the sockaddr pointer
     * from the kernel-side connect path.
     */
    bpf_probe_read_kernel(
        &family,
        sizeof(family),
        (char *)uaddr);

    bpf_probe_read_kernel(
        &dport,
        sizeof(dport),
        (char *)uaddr + 2);

    bpf_probe_read_kernel(
        &daddr,
        sizeof(daddr),
        (char *)uaddr + 4);

    e.family = family;
    e.dport = dport;
    e.daddr = daddr;

    struct kg_network_policy_key policy_key = {};
    policy_key.family = family;
    policy_key.dport = dport;
    policy_key.daddr = daddr;

    u32 *policy = network_policy.lookup(&policy_key);
    if (policy)
        e.policy = *policy;


    connect_events.ringbuf_output(&e, sizeof(e), 0);

    return 0;
}