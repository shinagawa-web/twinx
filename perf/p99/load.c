#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct { uint64_t due, start, up, first, end; uint16_t port; } Sample;
typedef struct { int fd; Sample s; } Conn;
typedef struct { int conns, cpu; double rate; uint64_t from, until; Sample *out; size_t n, late, errors; } Thread;

static struct sockaddr_in to;
static const char ask[] = "GET /return HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }

static void begin(Thread *t, int ep, Conn *c, uint64_t due) {
    c->fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    memset(&c->s, 0, sizeof c->s);
    c->s.start = now();
    c->s.due = due ? due : c->s.start;
    if (connect(c->fd, (void *)&to, sizeof to) < 0 && errno != EINPROGRESS) t->errors++;
    struct sockaddr_in me; socklen_t len = sizeof me;
    getsockname(c->fd, (void *)&me, &len);
    c->s.port = ntohs(me.sin_port);
    struct epoll_event e = { .events = EPOLLIN | EPOLLOUT, .data.ptr = c };
    epoll_ctl(ep, EPOLL_CTL_ADD, c->fd, &e);
}

static void *run(void *arg) {
    Thread *t = arg;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(t->cpu, &set); sched_setaffinity(0, sizeof set, &set);
    int ep = epoll_create1(0);
    Conn *conns = calloc(t->conns, sizeof *conns), **idle = calloc(t->conns, sizeof *idle);
    int idles = 0;
    double gap = t->rate > 0 ? 1e9 / t->rate : 0, next = now() + gap * (t->cpu % 7) / 7;
    for (int i = 0; i < t->conns; i++) { if (gap) idle[idles++] = &conns[i]; else begin(t, ep, &conns[i], 0); }
    struct epoll_event ev[256];
    char buf[4096];
    while (now() < t->until) {
        if (gap) while (idles && next <= now()) { begin(t, ep, idle[--idles], (uint64_t)next); next += gap; }
        int n = epoll_wait(ep, ev, 256, gap ? 0 : 100);
        for (int i = 0; i < n; i++) {
            Conn *c = ev[i].data.ptr;
            if (!c->s.up && (ev[i].events & EPOLLOUT)) {
                c->s.up = now();
                if (write(c->fd, ask, sizeof ask - 1) < 0) t->errors++;
                struct epoll_event e = { .events = EPOLLIN, .data.ptr = c };
                epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &e);
                continue;
            }
            ssize_t got;
            while ((got = read(c->fd, buf, sizeof buf)) > 0) if (!c->s.first) c->s.first = now();
            if (got < 0 && errno == EAGAIN) continue;
            if (got < 0 || !c->s.first) t->errors++;
            c->s.end = now();
            close(c->fd);
            if (c->s.start >= t->from && c->s.first && t->n < 8000000) t->out[t->n++] = c->s;
            if (gap) idle[idles++] = c; else begin(t, ep, c, 0);
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 6) return 2;
    to.sin_family = AF_INET; to.sin_port = htons(atoi(argv[1])); to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int conns = atoi(argv[2]), threads = argc - 6; double seconds = atof(argv[3]), rate = atof(argv[4]);
    Thread t[16]; pthread_t id[16];
    uint64_t begun = now();
    for (int i = 0; i < threads; i++) {
        t[i] = (Thread){ .conns = conns / threads + (i < conns % threads), .cpu = atoi(argv[6 + i]), .rate = rate / threads, .from = begun + 300000000ull, .until = begun + 300000000ull + (uint64_t)(seconds * 1e9), .out = malloc(8000000 * sizeof(Sample)) };
        pthread_create(&id[i], 0, run, &t[i]);
    }
    FILE *f = fopen(argv[5], "w");
    size_t n = 0, errors = 0;
    for (int i = 0; i < threads; i++) { pthread_join(id[i], 0); fwrite(t[i].out, sizeof(Sample), t[i].n, f); n += t[i].n; errors += t[i].errors; }
    fclose(f);
    printf("%.0f %zu\n", n / seconds, errors);
}
