#ifndef SSHD_PROCESS_H
#define SSHD_PROCESS_H

/* Process classification shared by the BPF probe and the Zig unit tests
 * (see src/detect/linux/ebpf.zig). Keep it free of BPF helpers and kernel
 * types so it compiles for both targets. */

#ifndef __always_inline
#define __always_inline inline
#endif

#define PROC_COMM_LEN 16

static __always_inline int comm_is(const char *comm, const char *name)
{
    for (int i = 0; i < PROC_COMM_LEN; i++) {
        if (comm[i] != name[i])
            return 0;
        if (name[i] == 0)
            return 1;
    }
    return 0;
}

/* Does the exit of this process mean an SSH session ended?
 *
 * Matching every "sshd*" process is not enough: config checks (sshd -T, run
 * periodically by some monitoring agents), the listener itself and helpers
 * such as sshd-keygen all exit without any client having disconnected.
 *
 *  - OpenSSH 9.8+ runs each connection in its own sshd-session binary. The
 *    parent is irrelevant: a listener restart reparents live sessions to init.
 *  - Older versions use the same binary for everything. known_session is set
 *    when the probe saw this sshd being forked by another sshd or starting a
 *    user's shell, and survives the same reparenting. The current parent
 *    covers sessions that were already open when the probe was loaded. */
static __always_inline int is_ssh_session_process(const char *comm, const char *parent_comm,
                                                  int known_session)
{
    if (comm_is(comm, "sshd-session"))
        return 1;
    return comm_is(comm, "sshd") && (known_session || comm_is(parent_comm, "sshd"));
}

#endif
