#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
enum { SEND, SENT, SENT_BYTES, SEND_FAIL, RECV, RECV_MSGS, RECV_BYTES, RECV_FAIL, WAIT, WAIT_ZERO, WRITE, GSO, GRO, CLOCK, N };
static long none[2100];
static long *n = none;
static void add(int i, long v) { __atomic_fetch_add(&n[i], v, __ATOMIC_RELAXED); }
static void size(int base, long v) { add(base + (v < 1600 ? v / 32 : 50), 1); }
__attribute__((constructor)) static void init(void) {
    int f = open(getenv("IO_OUT"), O_RDWR);
    if (f >= 0) { void *m = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0); if (m != MAP_FAILED) n = m; }
}
static long control(struct msghdr *h, int kind) {
    for (struct cmsghdr *c = CMSG_FIRSTHDR(h); c; c = CMSG_NXTHDR(h, c))
        if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == kind) return *(unsigned short *)CMSG_DATA(c);
    return 0;
}
static void parts(int base, int count, int total, long bytes, long seg) {
    long k = seg && bytes ? (bytes + seg - 1) / seg : 1;
    add(count, k); add(total, bytes);
    for (long i = 0; i < k; i++) size(base, seg && i < k - 1 ? seg : seg ? bytes - seg * (k - 1) : bytes);
}
ssize_t sendmsg(int fd, const struct msghdr *h, int fl) {
    static ssize_t (*real)(int, const struct msghdr *, int);
    if (!real) real = dlsym(RTLD_NEXT, "sendmsg");
    ssize_t r = real(fd, h, fl);
    int e = errno;
    add(SEND, 1);
    if (r < 0) add(SEND_FAIL, 1);
    else { long g = control((struct msghdr *)h, UDP_SEGMENT); if (g) add(GSO, 1); parts(100, SENT, SENT_BYTES, r, g); }
    errno = e;
    return r;
}
ssize_t recvmsg(int fd, struct msghdr *h, int fl) {
    static ssize_t (*real)(int, struct msghdr *, int);
    if (!real) real = dlsym(RTLD_NEXT, "recvmsg");
    ssize_t r = real(fd, h, fl);
    int e = errno;
    add(RECV, 1);
    if (r < 0) add(RECV_FAIL, 1);
    else { long g = control(h, UDP_GRO); if (g) add(GRO, 1); parts(200, RECV_MSGS, RECV_BYTES, r, g); }
    errno = e;
    return r;
}
static void many(struct mmsghdr *v, int r) {
    add(RECV, 1);
    if (r < 0) add(RECV_FAIL, 1);
    for (int i = 0; i < r; i++) { long g = control(&v[i].msg_hdr, UDP_GRO); if (g) add(GRO, 1); parts(200, RECV_MSGS, RECV_BYTES, v[i].msg_len, g); }
}
int recvmmsg(int fd, struct mmsghdr *v, unsigned c, int fl, struct timespec *t) {
    static int (*real)(int, struct mmsghdr *, unsigned, int, struct timespec *);
    if (!real) real = dlsym(RTLD_NEXT, "recvmmsg");
    int r = real(fd, v, c, fl, t);
    int e = errno;
    many(v, r);
    errno = e;
    return r;
}
long syscall(long k, ...) {
    static long (*real)(long, ...);
    long a[6];
    va_list l;
    va_start(l, k);
    for (int i = 0; i < 6; i++) a[i] = va_arg(l, long);
    va_end(l);
    if (!real) real = dlsym(RTLD_NEXT, "syscall");
    long r = real(k, a[0], a[1], a[2], a[3], a[4], a[5]);
    int e = errno;
    if (k == SYS_recvmmsg) many((struct mmsghdr *)a[1], r);
    errno = e;
    return r;
}
int epoll_wait(int fd, struct epoll_event *v, int c, int t) {
    static int (*real)(int, struct epoll_event *, int, int);
    if (!real) real = dlsym(RTLD_NEXT, "epoll_wait");
    add(WAIT, 1);
    if (!t) add(WAIT_ZERO, 1);
    return real(fd, v, c, t);
}
int epoll_pwait(int fd, struct epoll_event *v, int c, int t, const sigset_t *s) {
    static int (*real)(int, struct epoll_event *, int, int, const sigset_t *);
    if (!real) real = dlsym(RTLD_NEXT, "epoll_pwait");
    add(WAIT, 1);
    if (!t) add(WAIT_ZERO, 1);
    return real(fd, v, c, t, s);
}
