#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#define MOST 3000000
struct rec { uint64_t at; uint32_t took; int32_t got; uint16_t fd; uint16_t op; uint32_t pad; };
static struct { uint64_t n; } *head;
static struct rec *recs;
static volatile char *on;
static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static void fresh(void) {
    char name[200];
    head = 0;
    snprintf(name, sizeof name, "%s.%d", getenv("TRACE_OUT") ?: "/work/trace", getpid());
    int f = open(name, O_RDWR | O_CREAT | O_TRUNC, 0644);
    size_t size = 24 + sizeof(struct rec) * (size_t)MOST;
    if (f < 0) return;
    if (ftruncate(f, size) == 0) {
        char *m = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
        if (m != MAP_FAILED) { head = (void *)m; recs = (void *)(m + 24); }
    }
    close(f);
}
__attribute__((constructor)) static void init(void) {
    int f = open(getenv("TRACE_FLAG") ?: "/work/trace-flag", O_RDONLY);
    if (f >= 0) { char *m = mmap(0, 1, PROT_READ, MAP_SHARED, f, 0); if (m != MAP_FAILED) on = m; close(f); }
    fresh();
    pthread_atfork(0, 0, fresh);
}
static void note(int op, int fd, long got, uint64_t from) {
    if (!head) return;
    uint64_t i = __atomic_fetch_add(&head->n, 1, __ATOMIC_RELAXED);
    if (i < MOST) recs[i] = (struct rec){from, now() - from, got, fd, op, 0};
}
#define WRAP(op, ret, name, params, args, fd) \
    ret traced_##name params __asm__(#name); \
    ret traced_##name params { static ret (*real) params; if (!real) real = dlsym(RTLD_NEXT, #name); \
        if (!on || !*on) return real args; uint64_t t = now(); ret r = real args; int kept = errno; note(op, fd, r, t); errno = kept; return r; }
WRAP(1, int, epoll_wait, (int e, struct epoll_event *v, int m, int t_), (e, v, m, t_), m)
WRAP(1, int, epoll_pwait, (int e, struct epoll_event *v, int m, int t_, const sigset_t *s), (e, v, m, t_, s), m)
WRAP(2, ssize_t, read, (int f, void *b, size_t n), (f, b, n), f)
WRAP(2, ssize_t, readv, (int f, const struct iovec *b, int n), (f, b, n), f)
WRAP(2, ssize_t, recvfrom, (int f, void *b, size_t n, int g, struct sockaddr *a, socklen_t *l), (f, b, n, g, a, l), f)
WRAP(2, ssize_t, recvmsg, (int f, struct msghdr *b, int g), (f, b, g), f)
ssize_t traced_recv(int f, void *b, size_t n, int g) __asm__("recv");
ssize_t traced_recv(int f, void *b, size_t n, int g) {
    static ssize_t (*real)(int, void *, size_t, int); if (!real) real = dlsym(RTLD_NEXT, "recv");
    if (!on || !*on) return real(f, b, n, g);
    uint64_t t = now(); ssize_t r = real(f, b, n, g); int kept = errno; note(g & MSG_PEEK ? 3 : 2, f, r, t); errno = kept; return r;
}
WRAP(4, ssize_t, write, (int f, const void *b, size_t n), (f, b, n), f)
WRAP(4, ssize_t, writev, (int f, const struct iovec *b, int n), (f, b, n), f)
WRAP(4, ssize_t, send, (int f, const void *b, size_t n, int g), (f, b, n, g), f)
WRAP(4, ssize_t, sendto, (int f, const void *b, size_t n, int g, const struct sockaddr *a, socklen_t l), (f, b, n, g, a, l), f)
WRAP(4, ssize_t, sendmsg, (int f, const struct msghdr *b, int g), (f, b, g), f)
WRAP(5, int, connect, (int f, const struct sockaddr *a, socklen_t l), (f, a, l), f)
WRAP(6, int, accept4, (int f, struct sockaddr *a, socklen_t *l, int g), (f, a, l, g), f)
WRAP(7, int, close, (int f), (f), f)
