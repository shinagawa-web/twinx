"""Puts every kernel sample of a perf record in one group by its stack, and writes the table.

    perf script -i perf.data -F event,period,ip,sym | python3 kernel_groups.py <title> <requests>

python3 -m doctest kernel_groups.py checks the grouping.
"""
import collections
import re
import sys

ENTRY, EPOLL, SEND, RECEIVE, PEER, SCHEDULER, COPY, FILES, OTHER = GROUPS = (
    "system call entry and exit", "epoll and wake-ups", "TCP/IP send", "TCP/IP receive, its own",
    "peer's work inside its send", "interrupts and scheduler", "copying", "socket and file handling", "other")

RULE = ("rule: softirq, net_rx_action, tcp_v4_rcv, sock_def_readable and all they call are the peer's when a send or transmit "
        "is above them; else the innermost frame that names a group wins; entry and exit only when no such frame is there "
        "and the sample is in the entry code itself")

NETWORK_RX = (r"net_rx_action|_*napi_poll|process_backlog|_*netif_receive_skb\w*|ip_rcv\w*|ip_local_deliver\w*|"
              r"ip_protocol_deliver_rcu|ip6?_sublist_rcv\w*|ipv6_rcv|tcp_v[46]_rcv")
SOFTIRQ = r"do_softirq|_*do_softirq|do_softirq_own_stack|____do_softirq|call_on_irq_stack|handle_softirqs"

FRAMES = [(group, re.compile(names)) for group, names in (
    (COPY, r"_*arch_copy_(to|from)_user|_*copy_(to|from)_(user|iter)\w*|raw_copy_\w+|copy_user_\w+|rep_movs_alternative|"
           r"_*copy_page\w*|copy_highpage|copy_user_highpage|copy_folio\w*|copy_mc_\w+|_*skb_datagram_iter|"
           r"skb_copy_datagram_\w+|simple_copy_to_iter|memcpy_(to|from)_\w+|csum_and_copy_\w+|csum_partial_copy\w*"),
    (ENTRY, r"syscall_trace_(enter|exit)|_*secure_computing|_*seccomp_\w+|_*audit_syscall_\w+|"
            r"_*syscall_(enter|exit)_\w+|exit_to_user_mode\w*|do_notify_resume|_*rseq_\w+|fpsimd_\w+"),
    (SCHEDULER, r"_*schedule|preempt_schedule\w*|_*cond_resched|finish_task_switch|_*switch_to(_asm)?|"
                r"el1h?_64_irq\w*|el[01]_(interrupt|irq|fiq)|el0t_64_irq\w*|el0t_64_fiq\w*|gic_handle_irq|"
                r"do_interrupt_handler|(asm_)?sysvec_\w+|(asm_)?common_interrupt|_*irq_exit_rcu|irq_exit|"
                r"run_timer_softirq|rcu_core\w*|tasklet_action\w*|sched_balance_softirq|run_rebalance_domains|"
                r"hrtimer_interrupt|update_process_times|ret_from_fork\w*"),
    (EPOLL, r"do_epoll_\w+|ep_\w+|eventpoll_\w+|_*wake_up\w*|try_to_wake_up|default_wake_function|sock_poll|tcp_poll|"
            r"sock_def_readable|sock_def_write_space|sk_stream_write_space|eventfd_\w+|do_eventfd|do_futex|futex_\w+"),
    (SEND, r"_*sys_(sendto|sendmsg|sendmmsg)|_*sock_sendmsg\w*|sock_write_iter|inet6?_sendmsg|tcp_sendmsg\w*|udp_sendmsg|"
           r"tcp_push|_*tcp_push_pending_frames|tcp_push_one|tcp_write_xmit|_*tcp_transmit_skb|_*tcp_send_ack|tcp_send_fin|"
           r"_*ip_queue_xmit|_*ip_local_out|ip_output|_*ip_finish_output\w*|_*dev_queue_xmit|dev_hard_start_xmit|"
           r"loopback_xmit|_*netif_rx\w*|enqueue_to_backlog|splice_to_socket|ksys_write|vfs_writev?|do_writev|do_iter_write|"
           r"do_iter_readv_writev"),
    (RECEIVE, r"_*sys_(recvfrom|recvmsg|recvmmsg)|sock_recvmsg\w*|sock_read_iter|inet6?_recvmsg|tcp_recvmsg\w*|udp_recvmsg|"
              r"_*release_sock|sk_backlog_rcv|tcp_v[46]_do_rcv|tcp_rcv_\w+|tcp_ack|tcp_data_queue|_*tcp_cleanup_rbuf|"
              r"ksys_read|vfs_readv?|do_readv|do_iter_read|" + NETWORK_RX),
    (FILES, r"do_sys_open\w*|do_filp_open|path_openat|getname\w*|_*fput|_*fput_sync|filp_(close|flush)|close_fd|file_close_fd\w*|"
            r"sock_close|_*sock_release|_*tcp_close|inet6?_release|inet_shutdown|_*sys_(shutdown|accept4\w*|connect\w*|socket|"
            r"setsockopt|getsockopt|getsockname|getpeername|bind|listen)|do_accept|inet_(csk_)?accept|_*inet_stream_connect|"
            r"tcp_v[46]_connect|tcp_connect|sock_alloc\w*|_*sock_create|do_sock_[sg]etsockopt|"
            r"vfs_(fstat\w*|statx?|getattr\w*|open)|do_statx|cp_new_stat|do_sendfile|splice_\w+|do_splice\w*|filemap_\w+|"
            r"generic_file_\w+|generic_perform_write|(ext4|shmem|xfs|btrfs|ovl|overlay)_\w+|"
            r"do_fcntl|do_vfs_ioctl|sock_ioctl"),
)]

CALLS = {
    EPOLL: "epoll_wait epoll_pwait epoll_pwait2 epoll_ctl epoll_create1 eventfd2 futex",
    SEND: "sendto sendmsg sendmmsg write writev",
    RECEIVE: "recvfrom recvmsg recvmmsg read readv",
    FILES: "open openat openat2 close close_range fstat newfstat newfstatat newstat statx sendfile sendfile64 splice accept "
           "accept4 connect socket setsockopt getsockopt getsockname getpeername shutdown bind listen fcntl ioctl pread64 "
           "pwrite64 lseek readlink readlinkat access faccessat",
    SCHEDULER: "sched_yield",
}
CALL_GROUP = {call: group for group, calls in CALLS.items() for call in calls.split()}
WRAPPER = re.compile(r"_*(?:arm64|x64|se|do)_sys_(\w+)")

ENTRY_ITSELF = re.compile(
    r"el0t_64_sync(_handler)?|el0_svc\w*|do_el0_svc|invoke_syscall\w*|ret_to_user|finish_ret_to_user|vectors|tramp_\w+|"
    r"entry_SYSCALL_64\w*|entry_SYSRETQ\w*|syscall_return_via_sysret|do_syscall_64|x64_sys_call|_*(arm64|x64)_sys_\w+")

BELOW_SEND = re.compile(rf"{NETWORK_RX}|{SOFTIRQ}|sock_def_readable")
SOFTIRQ = re.compile(SOFTIRQ)
OWN_BACKLOG = re.compile(r"_*release_sock|sk_backlog_rcv")
KERNEL = 1 << 63


def frame_group(symbol):
    for group, names in FRAMES:
        if names.fullmatch(symbol):
            return group
    if SOFTIRQ.fullmatch(symbol):
        return SCHEDULER
    call = WRAPPER.fullmatch(symbol)
    return CALL_GROUP.get(call[1]) if call else None


def plain(symbol):
    """The name in the source: without what the compiler adds after a dot, and arm64's __pi_ alias."""
    return re.sub(r"^__pi_(?=.)", "", symbol.split(".")[0].split("+")[0])


def group_of(stack):
    """The group of a stack of kernel symbols, the innermost first.

    >>> arm = ["invoke_syscall.constprop.0", "el0_svc_common.constprop.0", "do_el0_svc", "el0_svc",
    ...        "el0t_64_sync_handler", "el0t_64_sync"]
    >>> x86 = ["x64_sys_call", "do_syscall_64", "entry_SYSCALL_64_after_hwframe"]
    >>> arm_send = ["tcp_write_xmit", "__tcp_push_pending_frames", "tcp_push", "tcp_sendmsg_locked", "tcp_sendmsg",
    ...             "inet_sendmsg", "__sys_sendto", "__arm64_sys_sendto"] + arm
    >>> x86_send = ["tcp_write_xmit", "tcp_sendmsg_locked", "tcp_sendmsg", "sock_write_iter", "vfs_writev", "do_writev"] + x86
    >>> softirq = ["net_rx_action", "handle_softirqs", "__do_softirq", "____do_softirq", "call_on_irq_stack",
    ...            "do_softirq_own_stack", "do_softirq", "__local_bh_enable_ip", "__dev_queue_xmit", "ip_finish_output2"]

    >>> group_of(["el0_svc"] + arm[4:]), group_of(["entry_SYSCALL_64"])
    ('system call entry and exit', 'system call entry and exit')
    >>> group_of(["bpf_prog_1234_sample", "__seccomp_filter", "__secure_computing", "syscall_trace_enter"] + arm[1:])
    'system call entry and exit'
    >>> group_of(["ep_send_events", "ep_poll", "do_epoll_wait", "__arm64_sys_epoll_pwait"] + arm)
    'epoll and wake-ups'
    >>> group_of(["__put_user_nocheck_8", "ep_poll", "do_epoll_wait", "__x64_sys_epoll_wait"] + x86)
    'epoll and wake-ups'
    >>> group_of(["finish_task_switch.isra.0", "__schedule", "schedule", "ep_poll", "do_epoll_wait"] + arm)
    'interrupts and scheduler'

    >>> group_of(["__kmalloc_node", "__alloc_skb", "tcp_stream_alloc_skb"] + arm_send[3:])
    'TCP/IP send'
    >>> group_of(["__local_bh_enable_ip", "__dev_queue_xmit"] + x86_send)
    'TCP/IP send'
    >>> group_of(["__arch_copy_from_user", "_copy_from_iter"] + arm_send[3:])
    'copying'
    >>> group_of(["rep_movs_alternative", "_copy_to_iter", "tcp_recvmsg_locked", "tcp_recvmsg", "__sys_recvfrom"] + x86)
    'copying'

    >>> group_of(["try_to_wake_up", "ep_poll_callback", "__wake_up_common", "sock_def_readable", "tcp_rcv_established",
    ...           "tcp_v4_do_rcv", "tcp_v4_rcv", "process_backlog", "__napi_poll"] + softirq + arm_send)
    "peer's work inside its send"
    >>> group_of(softirq[1:] + x86_send)
    "peer's work inside its send"
    >>> group_of(["tcp_ack", "tcp_rcv_established", "tcp_v4_do_rcv", "__release_sock", "release_sock", "tcp_sendmsg"] + arm)
    'TCP/IP receive, its own'
    >>> group_of(["sock_def_readable", "tcp_data_queue", "tcp_v4_do_rcv", "__release_sock", "release_sock", "tcp_sendmsg"] + x86)
    'epoll and wake-ups'
    >>> group_of(["tcp_v4_rcv", "net_rx_action", "handle_softirqs", "irq_exit_rcu", "el1_interrupt", "el1h_64_irq"])
    'TCP/IP receive, its own'

    >>> group_of(["ktime_get", "el1_interrupt", "el1h_64_irq_handler", "el1h_64_irq", "tcp_sendmsg_locked"] + arm)
    'interrupts and scheduler'
    >>> group_of(["update_load_avg", "sysvec_apic_timer_interrupt", "asm_sysvec_apic_timer_interrupt"])
    'interrupts and scheduler'
    >>> group_of(["kfree", "do_sys_openat2", "__arm64_sys_openat"] + arm), group_of(["__fget_light", "__x64_sys_sendfile64"] + x86)
    ('socket and file handling', 'socket and file handling')
    >>> group_of(["tcp_sendmsg_locked", "splice_to_socket", "splice_direct_to_actor", "do_sendfile"] + arm)
    'TCP/IP send'
    >>> group_of(["clear_page", "handle_mm_fault", "do_page_fault", "do_mem_abort", "el0_da", "el0t_64_sync_handler", "el0t_64_sync"])
    'other'
    >>> group_of(["some_helper", "do_syscall_64", "entry_SYSCALL_64_after_hwframe"]), group_of([])
    ('other', 'other')
    """
    stack = [plain(s) for s in stack]
    above = False
    for symbol in reversed(stack):
        if OWN_BACKLOG.fullmatch(symbol):
            above = False
        elif above and BELOW_SEND.fullmatch(symbol):
            return PEER
        elif frame_group(symbol) == SEND:
            above = True
    for symbol in stack:
        group = frame_group(symbol)
        if group and not (symbol is stack[0] and ENTRY_ITSELF.fullmatch(symbol)):
            return group
    return ENTRY if stack and ENTRY_ITSELF.fullmatch(stack[0]) else OTHER


def samples(script):
    """The event, the period and the frames (address and symbol, the innermost first) of each sample of perf script.

    >>> list(samples(["  250 cycles:ku: ", "\\tffff800080010000 el0_svc+0x10", "", "  9 cycles:ku:  aaaa1234 main", ""]))
    [('cycles', 250, [(18446603338368745472, 'el0_svc+0x10')]), ('cycles', 9, [(2863272500, 'main')])]
    """
    sample = None
    for line in list(script) + [""]:
        head = re.match(r"\s*(\d+)\s+([\w./-]+(?::\w+)?):\s*(.*)$", line)
        if head:
            if sample:
                yield sample
            sample, line = (head[2].split(":")[0], int(head[1]), []), head[3]
        frame = re.match(r"\s*([0-9a-f]+)\s+(\S.*)$", line)
        if frame and sample:
            sample[2].append((int(frame[1], 16), frame[2].strip()))
        elif not line.strip() and sample and sample[2]:
            yield sample
            sample = None
    if sample:
        yield sample


def table(title, script, requests):
    """The table for the output of perf script of a round that answered so many requests, or None if not known.

    >>> print(table("t", ["6 cycles:ku:", " ffff800080010000 el0_svc", "", "2 cycles:ku:", " ffff800080010000 odd", "",
    ...                   "2 cycles:ku:", " aaaa1234 main", ""], 2).split("# rule")[0].rstrip())
    # t
    group                            % of all  % of kernel  cycles/request
    system call entry and exit           60.0         75.0             3.0
    epoll and wake-ups                    0.0          0.0             0.0
    TCP/IP send                           0.0          0.0             0.0
    TCP/IP receive, its own               0.0          0.0             0.0
    peer's work inside its send           0.0          0.0             0.0
    interrupts and scheduler              0.0          0.0             0.0
    copying                               0.0          0.0             0.0
    socket and file handling              0.0          0.0             0.0
    other                                20.0         25.0             1.0
    kernel, all groups                   80.0        100.0             4.0
    user                                 20.0            -             1.0
    all                                 100.0            -             5.0
    """
    groups, others, seen = collections.Counter(), collections.Counter(), collections.Counter()
    user = seccomp = unnamed = 0
    for event, period, frames in samples(script):
        seen[event] += 1
        if not frames or frames[0][0] < KERNEL:
            user += period
            continue
        stack = [symbol for address, symbol in frames if address >= KERNEL]
        group = group_of(stack)
        groups[group] += period
        unnamed += period if stack[0] == "[unknown]" else 0
        seccomp += period if group == ENTRY and any("secure_computing" in s or "seccomp" in s for s in stack) else 0
        if group == OTHER:
            others[" < ".join(plain(s) for s in stack[:3])] += period
    kernel = sum(groups.values())
    if not kernel + user:
        return f"# {title}\nno samples\n"
    unit = "cycles" if "cycles" in seen else "ns"

    def row(name, value, of_kernel=True):
        share = f"{100 * value / kernel:.1f}" if of_kernel and kernel else "-"
        each = f"{value / requests:.1f}" if requests else "-"
        return f"{name:<31}{100 * value / (kernel + user):>10.1f}{share:>13}{each:>16}"

    lines = [f"# {title}", f"{'group':<31}{'% of all':>10}{'% of kernel':>13}{unit + '/request':>16}"]
    lines += [row(g, groups[g]) for g in GROUPS]
    lines += [row("kernel, all groups", kernel), row("user", user, False), row("all", kernel + user, False),
              "", f"# {RULE}",
              f"# {sum(seen.values())} samples of {', '.join(seen)}, {requests or 'unknown'} requests",
              f"# seccomp, part of entry and exit: {100 * seccomp / (kernel + user):.1f} % of all",
              f"# kernel samples without a symbol: {100 * unnamed / (kernel + user):.1f} % of all",
              "", f"the ten largest of 'other', each with its callers, in % of all {unit}:"]
    lines += [f"{100 * n / (kernel + user):>6.2f}  {s}" for s, n in others.most_common(10)]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(table(sys.argv[1], sys.stdin, int(sys.argv[2]) if len(sys.argv) > 2 else None), end="")
