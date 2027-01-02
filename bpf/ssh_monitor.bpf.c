#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "ssh_monitor.h"
#include "sshd_process.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* Which client each sshd process serves (key: PID). Filled when sshd looks up
 * its client's address, inherited on fork, removed on exit. */
struct conn_info {
    __u8 source_ip[16];
    __u16 source_port;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct conn_info);
} conn_map SEC(".maps");

/* Live processes known to serve an SSH session (key: PID): forked by sshd, or
 * an sshd that started a user's shell (covers socket-activated "sshd -i").
 * Entries are removed on exit, so a reused PID never inherits one. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} session_pids SEC(".maps");

const volatile __u16 target_port = 22;

/* Helper: check if a comm string starts with "sshd" */
static __always_inline int is_sshd_comm(const char *comm)
{
    return comm[0] == 's' && comm[1] == 's' && comm[2] == 'h' && comm[3] == 'd';
}

/*
 * Connection detection: fires when a TCP socket transitions to ESTABLISHED
 * on our SSH port. Captures client IP/port.
 */
SEC("tp/sock/inet_sock_set_state")
int handle_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    if (ctx->protocol != IPPROTO_TCP || ctx->newstate != TCP_ESTABLISHED)
        return 0;
    if (ctx->sport != target_port)
        return 0;

    struct ssh_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->event_type = SSH_EVENT_CONNECTION;
    e->tracked = 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = 0;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->source_port = ctx->dport;
    e->dest_port = ctx->sport;
    /* Remote/client address. The kernel fills daddr_v6 for IPv4 sockets too
     * (v4-mapped), while daddr is a dummy 127.0.0.6 on IPv6 sockets.
     * Read it with a helper: for a plain copy clang may offset the context
     * pointer, which older verifiers reject (seen on 5.15 to 6.12). */
    bpf_core_read(e->source_ip, sizeof(e->source_ip), &ctx->daddr_v6);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);

    return 0;
}

#define AF_INET 2
#define AF_INET6 10

/*
 * Client tracking: sshd asks the kernel for its client's address right after
 * accepting a connection, and again in the process serving the session.
 * Recording it there ties the address to the right process no matter how many
 * clients connect at the same time. The TCP tracepoint above cannot do that:
 * it runs in the context of whatever process the packet interrupted.
 */
static __always_inline int remember_client(struct socket *sock)
{
    char comm[PROC_COMM_LEN] = {};
    bpf_get_current_comm(&comm, sizeof(comm));
    if (!is_sshd_comm(comm))
        return 0;

    /* Port forwarding makes sshd look up other sockets as well */
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (BPF_CORE_READ(sk, __sk_common.skc_num) != target_port)
        return 0;

    struct conn_info ci = {};
    ci.source_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (ci.source_port == 0) /* the listening socket itself */
        return 0;

    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family == AF_INET) {
        __be32 addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        ci.source_ip[10] = 0xff;
        ci.source_ip[11] = 0xff;
        __builtin_memcpy(&ci.source_ip[12], &addr, sizeof(addr));
    } else if (family == AF_INET6) {
        BPF_CORE_READ_INTO(&ci.source_ip, sk, __sk_common.skc_v6_daddr);
    } else {
        return 0;
    }

    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    bpf_map_update_elem(&conn_map, &pid, &ci, BPF_ANY);
    return 0;
}

SEC("kprobe/inet_getname")
int BPF_KPROBE(handle_getname, struct socket *sock)
{
    return remember_client(sock);
}

SEC("kprobe/inet6_getname")
int BPF_KPROBE(handle_getname6, struct socket *sock)
{
    return remember_client(sock);
}

/*
 * Fork tracking: when sshd forks, propagate connection info to child.
 * This ensures each sshd child (and its descendants) can be mapped
 * back to the original client connection, fixing IP correlation
 * for concurrent sessions.
 */
SEC("tp/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    /* In sched_process_fork, the current task is the parent.
     * Use bpf_get_current_comm() — reading __data_loc fields
     * requires variable-offset ctx access which the verifier rejects. */
    char parent_comm[16] = {};
    bpf_get_current_comm(&parent_comm, sizeof(parent_comm));

    if (!is_sshd_comm(parent_comm))
        return 0;

    __u32 parent_pid = ctx->parent_pid;
    __u32 child_pid = ctx->child_pid;

    if (comm_is(parent_comm, "sshd")) {
        __u8 known = 1;
        bpf_map_update_elem(&session_pids, &child_pid, &known, BPF_ANY);
    }

    struct conn_info *info = bpf_map_lookup_elem(&conn_map, &parent_pid);
    if (info) {
        struct conn_info ci;
        __builtin_memcpy(&ci, info, sizeof(ci));
        bpf_map_update_elem(&conn_map, &child_pid, &ci, BPF_ANY);
    }

    return 0;
}

/*
 * Auth success detection: fires on any exec. If the parent process is
 * sshd/sshd-session and the new process is NOT sshd, it means a user
 * shell was spawned — i.e., authentication succeeded.
 */
SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    char comm[16] = {};
    char parent_comm[16] = {};

    bpf_get_current_comm(&comm, sizeof(comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    BPF_CORE_READ_STR_INTO(&parent_comm, parent, comm);

    /* Parent must be sshd/sshd-session */
    if (!is_sshd_comm(parent_comm))
        return 0;

    /* If we ourselves are also sshd, this is sshd's internal forking
       (privilege separation, etc.) — not a user login. The real user
       shell will have a non-sshd comm (bash, zsh, sh, etc.) */
    if (is_sshd_comm(comm))
        return 0;

    /* A login runs the user's shell or command in a new session. Programs that
     * sshd runs for itself stay in sshd's: PAM helpers such as unix_chkpwd, and
     * AuthorizedKeysCommand, which runs even if the key is then rejected. */
    if (!BPF_CORE_READ(task, signal, leader))
        return 0;

    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u32 ppid = BPF_CORE_READ(parent, tgid);
    __u8 known = 1;
    bpf_map_update_elem(&session_pids, &ppid, &known, BPF_ANY);

    struct ssh_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->event_type = SSH_EVENT_AUTH_SUCCESS;
    e->tracked = 0;
    e->pid = pid;
    e->ppid = ppid;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    __builtin_memcpy(e->comm, comm, sizeof(e->comm));

    /* Look up connection info: try own PID first (fork propagated),
     * then parent PID. */
    {
        struct conn_info *info = bpf_map_lookup_elem(&conn_map, &pid);
        if (!info)
            info = bpf_map_lookup_elem(&conn_map, &ppid);
        if (info) {
            __builtin_memcpy(e->source_ip, info->source_ip, 16);
            e->source_port = info->source_port;
            e->dest_port = target_port;
        } else {
            __builtin_memset(e->source_ip, 0, 16);
            e->source_port = 0;
            e->dest_port = 0;
        }
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * Disconnect detection: fires when a process serving an SSH session exits.
 */
SEC("tp/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
    char comm[PROC_COMM_LEN] = {};
    char parent_comm[PROC_COMM_LEN] = {};
    bpf_get_current_comm(&comm, sizeof(comm));

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    if (pid != (__u32)pid_tgid) /* a thread, not the process */
        return 0;

    /* Forget this PID whatever the process became, so that it can be reused */
    int known_session = bpf_map_delete_elem(&session_pids, &pid) == 0;
    struct conn_info client = {};
    struct conn_info *info = bpf_map_lookup_elem(&conn_map, &pid);
    if (info) {
        __builtin_memcpy(&client, info, sizeof(client));
        bpf_map_delete_elem(&conn_map, &pid);
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    BPF_CORE_READ_STR_INTO(&parent_comm, parent, comm);

    /* Ignore sshd processes that serve no client (sshd -T, listener, ...) */
    if (!is_ssh_session_process(comm, parent_comm, known_session))
        return 0;

    struct ssh_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp = bpf_ktime_get_ns();
    e->event_type = SSH_EVENT_DISCONNECT;
    e->tracked = known_session;
    e->pid = pid;
    e->ppid = 0;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    __builtin_memcpy(e->comm, comm, sizeof(e->comm));

    /* Zero if unknown. The parent's entry is no substitute: the listener's is
     * always the latest client, not necessarily this one. */
    __builtin_memcpy(e->source_ip, client.source_ip, 16);
    e->source_port = client.source_port;
    e->dest_port = target_port;

    bpf_ringbuf_submit(e, 0);
    return 0;
}
