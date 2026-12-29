"""Puts every sample of a perf record in one group, the kernel's by its stack and twinx's own by its symbol.

    perf script -i perf.data -F event,period,ip,sym,dso | c++filt > stacks
    perf script -i perf.data -G -F event,period,ip,sym,dso | c++filt > plain
    python3 kernel_groups.py <title> <requests> stacks plain [--user]

plain names the samples of user space, for which a record made with --kernel-callchains has no stack.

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


TOKIO, CLOCK, REQUEST, LOCATION, VARIABLES, ANSWER, DISK, UPSTREAM, HTTP2, HTTP3, TLS, COMPRESSION, PASSWORD, REGEX, FILTERS, \
    MEMORY, USER_OTHER = USER_GROUPS = (
        "tokio and wake-ups", "clocks and timers", "reading and parsing the request", "choosing server and location",
        "variables, rewrite and log", "building and sending the answer", "files", "upstream and backends", "HTTP/2", "HTTP/3",
        "TLS", "compression", "password hashes", "regular expressions", "body filters", "memory", "other")

INLINED = ("inlined code counts for the function it was inlined into: the groups of user space say where the code ended up, "
           "not where it was written")

CRATES = {crate: group for group, crates in {
    TOKIO: "tokio mio parking_lot parking_lot_core futures_core futures_util futures_task tokio_util",
    CLOCK: "chrono",
    HTTP3: "quinn quinn_proto quinn_udp",
    TLS: "rustls ring tokio_rustls webpki rustls_webpki rustls_pki_types x509_parser asn1_rs der_parser pkcs8 cryptoki rsa "
         "p256 p384 p521 ed25519_dalek ed448_goldilocks aes cbc camellia aria des crypto_bigint elliptic_curve ecdsa subtle",
    COMPRESSION: "flate2 libz_sys miniz_oxide zlib_rs crc32fast adler2 adler",
    PASSWORD: "pwhash yescrypt md5 md_5 blowfish sha1 sha2 sha_crypt salsa20 pbkdf2",
    REGEX: "regex regex_automata regex_syntax aho_corasick",
    REQUEST: "memchr",
    MEMORY: "bytes",
}.items() for crate in crates.split()}

MODULES = {module: group for group, modules in {
    CLOCK: "clock",
    REQUEST: "request proxy_protocol",
    LOCATION: "location loc_tree route server_name host try_files index listen by_name",
    VARIABLES: "vars params log map geo geoip split script rewrite userid cookie secure_link referer browser template "
               "written stream_text",
    ANSWER: "expires",
    DISK: "ofc disk autoindex dav symlinks piece",
    UPSTREAM: "upstream unbuffered body spool cache fastcgi memcached resolver stream stream_proxy stream_udp stream_upstream "
              "pass mail upgrade",
    HTTP2: "h2",
    HTTP3: "h3 bpf",
    TLS: "tls ktls ocsp name_constraints rsa pkcs11 openssl_conf tls_files tls_keys tls_names",
    COMPRESSION: "coding gzip",
    PASSWORD: "auth",
    REGEX: "backtrack pattern",
    FILTERS: "ssi sub mp4 charset image_filter",
}.items() for module in modules.split()}

HTTP = {name: group for group, names in {
    CLOCK: "now seconds lend_timer borrow_timer",
    REQUEST: "handed nodelay_settled head_end noted_end lines_end line_end http09 timed_out unless_read lend give_back begin "
             "asked spare_room expects framing take_body dechunk decode_chunked chunks chunks_onto lingering discard "
             "still_unread keep_body unbuffered wants_whole_body whole_body rest_of_body streams_body blank_first bad_method "
             "turn turns connection serving answer accept begun overflow Incoming Turns Places Seat reads_body read_body parse head_of head_from header_timeout unsafe_uri discard_unread",
    LOCATION: "server_when_read misdirected location_ahead server_ahead unread relocated location_captures default_at "
              "default_server default_of server route locate located location try_files found_request try_files_name tried_file "
              "server_rewrite index random_index prepare passed_level",
    VARIABLES: "log log_at log_to log_line to_file error_log file_at script run_held run_ahead set_var set_text matched "
               "set_captures clear_captures set_method args rendered told value name_captures expire",
    ANSWER: "status_line write put done in_memory status_code send send_from write_some send_watched poll_parts send_now "
            "send_send send_within send_direct send_part send_file sends_files put_body finish finish_within finish_with "
            "finish_discarding store_unsent returned respond add_headers header_filters field response head_alone keeps_alive "
            "in_chunk content_type exten etag_match not_modified precondition_fails range ranges_asked byte_ranges parts_fit "
            "page page_with page_reason reason serve special redirect error_page follow_error_pages intercepted_page "
            "exchange exchange_from without_body stub_status empty_gif send_up send_at_once send_with decimal digits pause "
            "whole_store framed store_discarding exchanged send_on send_the_rest send_with_file behind Pace HeadLines Page Response",
    DISK: "opened stated walk uri_file file_path root destination media_file flv directio_set direct opendir_error with_ifs "
          "read_direct file load FileBody",
    UPSTREAM: "proxy upstream fastcgi fastcgi_answer fastcgi_fetch fastcgi_entry fetch connect connect_within secure pooled "
              "upstream_uri upstream_header upstream_lines proxy_set_headers proxy_moved handled next_server choose_server "
              "mark_server pass pass_whole pass_pieces pass_body pass_body_while pass_beside pass_body_over_h2 piece_room "
              "read_piece read_went send_until_headed send_until_answered head_came renew kept_answer cache_look cache_zone "
              "cache_entry accel_redirect updater location_headers cgi_head memcached grpc_level own_level slice_of in_slices "
              "tunnel stream_stdin send_stdin_file resolved bound bound_as opened_to rewrite_redirect rewrite_cookie from_cache "
              "always_hidden hidden proxy_no_cache fastcgi_fields fastcgi_hit sliced slice_checked store_file Store kept_trailers failed_over_h2 ended_over_h2 closes",
    COMPRESSION: "gzip gzip_ok gunzip gzips coded code_with code_whole recoded",
    REGEX: "matches",
    FILTERS: "ssis ssi ssi_page ssi_answered ssi_body ssi_from ssi_command ssi_variable sub_filter substituted patterns subs "
             "SsiRead stub_output sub_line settle addition charset_from set_charset sent_page subrequest run_subrequest subrequest_of sub_body sub_answer",
    TLS: "ssl_name cert_error negotiated",
    HTTP2: "http2 multiplexed over_h2",
}.items() for name in names.split()}

C_NAMES = [(group, re.compile(names)) for group, names in (
    (MEMORY, r"_*(libc_)?(malloc|free|calloc|realloc|memalign|posix_memalign|aligned_alloc|cfree)(_\w+)?|_int_\w+|malloc_\w+|"
             r"unlink_chunk|sysmalloc|systrim|tcache_\w+|arena_\w+|_*mem(cpy|move|set|cmp|cmpeq)\w*|bcmp|_*rust_(alloc|dealloc|realloc)\w*|"
             r"_*(rdl|rg)_\w*alloc\w*|_*rustc::_*(rust|rdl|rg)_\w*alloc\w*|(m|mun|mre)map|madvise|brk|sbrk"),
    (CLOCK, r"_*(vdso|kernel)_(clock_)?get\w+|(_*)clock_gettime\w*|gettimeofday|time|localtime\w*|gmtime\w*"),
    (TOKIO, r"epoll_\w+|eventfd\w*|_*pthread_\w+|_*tls_get_addr|_*tlsdesc\w*|_*lll_\w+|sched_yield"),
    (COMPRESSION, r"deflate\w*|inflate\w*|longest_match\w*|_tr_\w+|crc32\w*|adler32\w*|compress_block|fill_window|slide_hash\w*|"
                  r"send_tree|scan_tree|build_tree|gen_bitlen|pqdownheap|flush_pending|read_buf|zcalloc|zcfree"),
    (TLS, r"ring_core_\w+|\w*(aes|gcm|ghash|sha256|sha512|chacha20|poly1305|x25519|p256|p384|bn_|ecp_|nistz|25519|x4x_|sqrx?8x|poly_hash)\w*|LIMBS?_\w+|mulx?4x\w*|(fe4?|ge)_\w+"),
    (PASSWORD, r"_*crypt(_r|_rn|_ra)?|_crypt_\w+"),
    (REQUEST, r"_*(libc_)?(recv|recvfrom|recvmsg|recvmmsg|accept4?|memr?chr\w*)"),
    (ANSWER, r"_*(libc_)?(send|sendto|sendmsg|sendmmsg|write|writev|sendfile(64)?)"),
    (DISK, r"_*(libc_)?(open|openat|open64|openat64|close|read|pread(64)?|preadv|pwrite(64)?|l?stat(64)?|fstat(at)?(64)?|statx|"
           r"readlink\w*|readdir\w*|opendir|lseek(64)?)"),
    (UPSTREAM, r"_*(libc_)?connect"),
)]

STANDARD_NAMES = [(group, re.compile(names)) for group, names in (
    (CLOCK, r"std::time::|std::sys::(\w+::)*time::"),
    (DISK, r"std::fs::|std::sys::fs::"),
    (ANSWER, r"std::net::tcp::TcpStream as core::io::write|std::net::tcp::TcpStream as std::io::Write"),
    (REQUEST, r"std::net::tcp::TcpStream as (core|std)::io::"),
)]

RUST_PATH = re.compile(r"(?<![\w:])[A-Za-z_]\w*(?:::(?:\{[^{}]*\}|[A-Za-z_]\w*))+")
STANDARD = {"core", "alloc", "std", "hashbrown", "compiler_builtins"}
CARRIES_A_FUTURE = re.compile(r"tokio::(runtime::task|task::|time::timeout|runtime::coop|macros)")


def of_path(path):
    """The group of the path of a function or type of one crate."""
    crate, *rest = path.split("::")
    if crate not in ("twinx", "twinx_engine"):
        return CRATES.get(crate, USER_OTHER)
    names = [part for part in rest if not part.startswith("{")]
    if crate == "twinx" and names[:1] == ["http"]:
        return next((HTTP[n] for n in reversed(names[1:]) if n in HTTP), USER_OTHER)
    return MODULES.get(names[0], USER_OTHER) if names else USER_OTHER


def without_hashes(symbol):
    """
    >>> without_hashes("<core[62e902411887be45]::option::Option<[u8]>>::take"), without_hashes("twinx::f::h0123456789abcdef")
    ('<core::option::Option<[u8]>>::take', 'twinx::f')
    """
    return re.sub(r"\[[0-9a-f]{6,16}\]|::h[0-9a-f]{16}$", "", symbol)


def with_method(symbol, path):
    """The path of a type with the method after it, when the symbol is one of <type>::method or <type as trait>::method.

    >>> with_method("<twinx::http::Turn as core::ops::Drop>::drop::<u8>", "twinx::http::Turn")
    'twinx::http::Turn::drop'
    """
    if not symbol.startswith("<"):
        return path
    depth = 0
    for i, c in enumerate(symbol):
        depth += (c == "<") - (c == ">" and symbol[i - 1] != "-")
        if not depth:
            return path + symbol[i + 1:].split("::<")[0]
    return path


def user_group(symbol, dso=""):
    """The group of a demangled symbol of user space of twinx.

    A function of the standard library with a type of a crate counts for that crate; a task or timeout of tokio, for the
    future it runs.

    >>> for s in ["<twinx::http::Turn>::add_headers::{closure#0}", "twinx::http::parse", "twinx::http::unheard_of",
    ...           "<twinx::h2::Connection>::frame", "twinx_engine::loc_tree::find::h0123456789abcdef",
    ...           "core::ptr::drop_in_place::<twinx::vars::Vars>", "<quinn_proto::connection::Connection>::poll_transmit",
    ...           "<tokio::runtime::io::driver::Driver>::turn",
    ...           "tokio::runtime::task::raw::poll::<twinx::h3::serve::{closure#0}, alloc::sync::Arc<tokio::task::local::Shared>>",
    ...           "<rustls::conn::ConnectionCommon<rustls::server::ServerConnectionData>>::read_tls",
    ...           "ring_core_0_17_14__aes_hw_ctr32_encrypt_blocks", "deflate_fast", "yescrypt::smix", "twinx::ssi::parse",
    ...           "<regex_automata::meta::regex::Regex>::search_slots", "__memcpy_avx_unaligned_erms", "_int_malloc",
    ...           "__vdso_clock_gettime", "twinx::ofc::look", "twinx::upstream::choose", "writev",
    ...           "<std::time::Instant>::elapsed", "mulx4x_internal", "__libc_pread",
    ...           "<std::thread::local::LocalKey<tokio::task::local::LocalData>>::with::<<tokio::x::Shared>::schedule::{closure#0}, ()>",
    ...           "<alloc::string::String as core::fmt::Write>::write_str"]:
    ...     print(user_group(s))
    building and sending the answer
    reading and parsing the request
    other
    HTTP/2
    choosing server and location
    variables, rewrite and log
    HTTP/3
    tokio and wake-ups
    HTTP/3
    TLS
    TLS
    compression
    password hashes
    body filters
    regular expressions
    memory
    memory
    clocks and timers
    files
    upstream and backends
    building and sending the answer
    clocks and timers
    TLS
    files
    tokio and wake-ups
    other
    >>> user_group("[unknown]", "/usr/lib/aarch64-linux-gnu/libc.so.6"), user_group("[unknown]", "[vdso]"), user_group("[unknown]")
    ('memory', 'clocks and timers', 'other')
    """
    if symbol == "[unknown]":
        return MEMORY if "libc.so" in dso else CLOCK if "vdso" in dso else USER_OTHER
    symbol = without_hashes(symbol)
    if symbol.startswith("compiler_builtins::mem") or "raw_vec::" in symbol:
        return MEMORY
    paths = [p for p in RUST_PATH.findall(symbol) if p.split("::")[0] not in STANDARD]
    if not paths:
        group = next((group for group, names in STANDARD_NAMES if names.search(symbol)), None)
        if group:
            return group
    if not paths or paths[0].startswith("__rustc"):
        name = re.sub(r"@.*|\.\w+$", "", symbol)
        return next((group for group, names in C_NAMES if names.fullmatch(name)), USER_OTHER)
    first = paths[0]
    if CARRIES_A_FUTURE.match(first):
        paths = [p for p in paths if not p.startswith("tokio::")] or paths
    return of_path(with_method(symbol, paths[0]) if paths[0] == first else paths[0])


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


def split_dso(frame):
    """
    >>> split_dso("main (/twinx/twinx)"), split_dso("<fn(u8) as X>::f (/twinx/twinx)"), split_dso("main")
    (('main', '/twinx/twinx'), ('<fn(u8) as X>::f', '/twinx/twinx'), ('main', ''))
    """
    found = re.fullmatch(r"(.*\S)\s+\(([^()]*(?:\([^()]*\))?)\)", frame)
    return (found[1], found[2]) if found else (frame, "")


def measure(title, script, requests, by_group=False, plain_script=None):
    """What table() writes, as a dict to be kept as JSON. With by_group, the samples of user space are put in groups too.
    plain_script is the output for the same samples without stacks: it says where those are that have none.

    >>> stacks = ["1 cycles:ku: ", "", "1 cycles:ku: ", "\tffff800080010000 el0_svc (k)", ""]
    >>> flat = ["1 cycles:ku:  aaaa1234 twinx::h2::run (/twinx/twinx)", "1 cycles:ku:  ffff800080010000 el0_svc (k)"]
    >>> found = measure("t", stacks, 1, True, flat)
    >>> found["user_groups"]["HTTP/2"]["percent"], found["kernel_groups"]["system call entry and exit"]["percent"]
    (50.0, 50.0)
    """
    kernel, user, seen = collections.Counter(), collections.Counter(), collections.Counter()
    others, symbols = collections.Counter(), collections.defaultdict(collections.Counter)
    parts = collections.Counter()
    found = list(samples(script))
    if plain_script:
        flat = list(samples(plain_script))
        if len(flat) != len(found):
            raise ValueError(f"{len(found)} samples with stacks, but {len(flat)} without")
        found = [(event, period, frames or at) for (event, period, frames), (_, _, at) in zip(found, flat)]
    for event, period, frames in found:
        seen[event] += 1
        if not frames or frames[0][0] < KERNEL:
            symbol, dso = split_dso(frames[0][1]) if frames else ("[unknown]", "")
            group = user_group(symbol, dso)
            user[group] += period
            if symbol == "[unknown]":
                symbol += f" in {dso.rsplit('/', 1)[-1] or 'no file'}"
                parts["user_without_symbol"] += period
            symbols[group][without_hashes(symbol)] += period
            continue
        stack = [split_dso(symbol)[0] for address, symbol in frames if address >= KERNEL]
        group = group_of(stack)
        kernel[group] += period
        parts["kernel_without_symbol"] += period if stack[0] == "[unknown]" else 0
        if group == ENTRY and any("secure_computing" in s or "seccomp" in s for s in stack):
            parts["seccomp"] += period
        if group == OTHER:
            others[" < ".join(plain(s) for s in stack[:3])] += period
    total = sum(kernel.values()) + sum(user.values())

    def entry(value):
        return {"percent": round(100 * value / total, 3) if total else None,
                "per_request": round(value / requests, 2) if requests else None}

    result = {"title": title, "unit": "cycles" if "cycles" in seen else "ns", "requests": requests,
              "samples": sum(seen.values()), "events": list(seen),
              "all": entry(total), "kernel": entry(sum(kernel.values())), "user": entry(sum(user.values())),
              "kernel_groups": {g: entry(kernel[g]) for g in GROUPS},
              "kernel_other": [{"stack": s, **entry(n)} for s, n in others.most_common(10)],
              **{name: entry(parts[name]) for name in ("seccomp", "kernel_without_symbol", "user_without_symbol")}}
    if by_group:
        result["user_note"] = INLINED
        result["user_groups"] = {g: entry(user[g]) for g in USER_GROUPS}
        result["user_symbols"] = {g: [{"symbol": s, **entry(n)} for s, n in symbols[g].most_common(10)] for g in USER_GROUPS
                                  if user[g] and (g == USER_OTHER or user[g] > 0.05 * total)}
    return result


def table(result):
    """The text of what measure() found.

    >>> script = ["6 cycles:ku:", " ffff800080010000 el0_svc ([kernel.kallsyms])", "", "2 cycles:ku:",
    ...           " ffff800080010000 odd ([kernel.kallsyms])", "", "2 cycles:ku:", " aaaa1234 twinx::h2::run (/twinx/twinx)", ""]
    >>> print(table(measure("t", script, 2)).split("# rule")[0].rstrip())
    # t
    group                                    % of all  % of kernel  cycles/request
    system call entry and exit                   60.0         75.0             3.0
    epoll and wake-ups                            0.0          0.0             0.0
    TCP/IP send                                   0.0          0.0             0.0
    TCP/IP receive, its own                       0.0          0.0             0.0
    peer's work inside its send                   0.0          0.0             0.0
    interrupts and scheduler                      0.0          0.0             0.0
    copying                                       0.0          0.0             0.0
    socket and file handling                      0.0          0.0             0.0
    other                                        20.0         25.0             1.0
    kernel, all groups                           80.0        100.0             4.0
    user                                         20.0            -             1.0
    all                                         100.0            -             5.0
    >>> grouped = measure("t", script, 2, by_group=True)
    >>> grouped["user_groups"]["HTTP/2"], grouped["user_symbols"]
    ({'percent': 20.0, 'per_request': 1.0}, {'HTTP/2': [{'symbol': 'twinx::h2::run', 'percent': 20.0, 'per_request': 1.0}]})
    >>> print("\\n".join(l for l in table(grouped).splitlines() if "user: HTTP/2 " in l or "h2::run" in l))
    user: HTTP/2                                 20.0            -             1.0
     20.00             1.0  twinx::h2::run
    >>> table(measure("t", [], 2))
    '# t\\nno samples\\n'
    """
    if not result["samples"]:
        return f"# {result['title']}\nno samples\n"
    of_kernel = result["kernel"]["percent"]

    def row(name, value, kernel=True):
        share = f"{100 * value['percent'] / of_kernel:.1f}" if kernel and of_kernel else "-"
        each = "-" if value["per_request"] is None else f"{value['per_request']:.1f}"
        return f"{name:<39}{value['percent']:>10.1f}{share:>13}{each:>16}".rstrip()

    def symbol_rows(rows, key):
        return [f"{r['percent']:>6.2f}{'-' if r['per_request'] is None else format(r['per_request'], '.1f'):>16}  {r[key]}" for r in rows]

    unit, groups = result["unit"], result.get("user_groups", {})
    lines = [f"# {result['title']}", f"{'group':<39}{'% of all':>10}{'% of kernel':>13}{unit + '/request':>16}"]
    lines += [row(g, v) for g, v in result["kernel_groups"].items()]
    lines += [row("kernel, all groups", result["kernel"])]
    lines += [row(f"user: {g}", v, False) for g, v in groups.items()]
    lines += [row("user, all groups" if groups else "user", result["user"], False), row("all", result["all"], False), "",
              f"# {RULE}"]
    lines += [f"# {result['user_note']}"] if groups else []
    lines += [f"# {result['samples']} samples of {', '.join(result['events'])}, {result['requests'] or 'unknown'} requests",
              f"# seccomp, part of entry and exit: {result['seccomp']['percent']:.1f} % of all",
              f"# samples without a symbol: kernel {result['kernel_without_symbol']['percent']:.1f}, "
              f"user {result['user_without_symbol']['percent']:.1f} % of all; in user space libc's count as memory",
              "", f"the kernel's 'other', the ten largest with their callers, in % of all and {unit}/request:"]
    lines += symbol_rows(result["kernel_other"], "stack")
    for group, rows in result.get("user_symbols", {}).items():
        lines += ["", f"user: {group}, the ten largest symbols, in % of all and {unit}/request:"] + symbol_rows(rows, "symbol")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    title, requests, stacks, flat = sys.argv[1:5]
    print(table(measure(title, open(stacks), int(requests), "--user" in sys.argv[5:], open(flat))), end="")
