#ifndef KERNELGUARD_EVENT_H
#define KERNELGUARD_EVENT_H

#define EVENT_EXEC        1
#define EVENT_CONNECT     2
#define EVENT_FILE_WRITE  3

#define COMM_LEN  16
#define PATH_LEN  256

#define KG_POLICY_ALLOW 1
#define KG_POLICY_DENY  2

struct kg_network_policy_key {
    unsigned short family;
    unsigned short dport;
    unsigned int daddr;
};

struct kg_event_header {
    unsigned long long ts_ns;
    unsigned int pid;
    unsigned int ppid;
    unsigned int uid;
    unsigned int event_type;
    char comm[COMM_LEN];
};

struct kg_exec_event {
    struct kg_event_header hdr;
    char filename[PATH_LEN];
};

struct kg_connect_event {
    struct kg_event_header hdr;
    unsigned int family;
    unsigned int dport;
    unsigned int daddr;
    unsigned int policy;
};

struct kg_file_write_event {
    struct kg_event_header hdr;
    unsigned long long count;
};

#endif
