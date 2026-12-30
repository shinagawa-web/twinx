#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

typedef struct { uint64_t at; uint16_t port, kind; uint32_t n; } Event;
enum { ROOM = 1 << 24, ACCEPT = 1, READ, WRITE, CLOSE, NOTHING, WAIT };
static Event *events;
static uint64_t *used;
static uint16_t ports[65536];

static void note(int kind, int port, int n) {
    if (!used) return;
    uint64_t i = __atomic_fetch_add(used, 1, __ATOMIC_RELAXED);
    if (i >= ROOM - 1) return;
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    events[i] = (Event){ t.tv_sec * 1000000000ull + t.tv_nsec, port, kind, n };
}

__attribute__((constructor)) static void begin(void) {
    const char *path = getenv("SEEN");
    if (!path) return;
    int fd = open(path, O_RDWR | O_CREAT, 0666);
    if (fd < 0 || ftruncate(fd, ROOM * sizeof(Event))) return;
    void *map = mmap(0, ROOM * sizeof(Event), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return;
    used = map; events = (Event *)map + 1;
}

#define REAL(f) static __typeof__(f) *real; if (!real) real = dlsym(RTLD_NEXT, #f)

int accept4(int l, struct sockaddr *a, socklen_t *len, int flags) {
    REAL(accept4);
    int fd = real(l, a, len, flags);
    if (fd < 0) note(NOTHING, 0, 0);
    else if (fd < 65536 && a && a->sa_family == AF_INET) { ports[fd] = ntohs(((struct sockaddr_in *)a)->sin_port); note(ACCEPT, ports[fd], fd); }
    return fd;
}
ssize_t recv(int fd, void *b, size_t n, int flags) { REAL(recv); ssize_t r = real(fd, b, n, flags); if (fd >= 0 && fd < 65536 && ports[fd]) note(READ, ports[fd], (int)r); return r; }
ssize_t send(int fd, const void *b, size_t n, int flags) { REAL(send); if (fd >= 0 && fd < 65536 && ports[fd]) note(WRITE, ports[fd], (int)n); return real(fd, b, n, flags); }
ssize_t writev(int fd, const struct iovec *v, int n) { REAL(writev); if (fd >= 0 && fd < 65536 && ports[fd]) note(WRITE, ports[fd], n); return real(fd, v, n); }
int close(int fd) { REAL(close); if (fd >= 0 && fd < 65536 && ports[fd]) { note(CLOSE, ports[fd], 0); ports[fd] = 0; } return real(fd); }
int epoll_wait(int e, struct epoll_event *v, int most, int ms) { REAL(epoll_wait); int n = real(e, v, most, ms); note(WAIT, 0, n); return n; }
