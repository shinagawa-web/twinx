#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
static volatile char *on;
static int out = -1;
static __thread int inside;
extern void *__libc_malloc(size_t), *__libc_calloc(size_t, size_t), *__libc_realloc(void *, size_t), *__libc_memalign(size_t, size_t);
extern void __libc_free(void *);
static __attribute__((noinline)) void note(char kind, size_t size) {
    if (!on || !*on || inside) return;
    inside = 1;
    void *at[24];
    char line[600];
    int n = backtrace(at, 24), used = snprintf(line, sizeof line, "%d %c %zu", getpid(), kind, size);
    for (int i = 1; i < n && used < 560; i++) {
        Dl_info d;
        if (dladdr(at[i], &d)) {
            const char *base = strrchr(d.dli_fname, '/');
            used += snprintf(line + used, sizeof line - used, " %.12s+%lx", base ? base + 1 : d.dli_fname, (long)((char *)at[i] - (char *)d.dli_fbase));
        }
    }
    line[used++] = '\n';
    if (write(out, line, used)) {}
    inside = 0;
}
__attribute__((constructor)) static void init(void) {
    void *at[4];
    inside = 1;
    backtrace(at, 4);
    int f = open(getenv("COUNT_FLAG"), O_RDWR);
    out = open(getenv("COUNT_OUT"), O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (f >= 0) { char *m = mmap(0, 1, PROT_READ, MAP_SHARED, f, 0); if (m != MAP_FAILED) on = m; }
    inside = 0;
}
void *malloc(size_t n) { note('m', n); return __libc_malloc(n); }
void *calloc(size_t a, size_t b) { note('c', a * b); return __libc_calloc(a, b); }
void *realloc(void *p, size_t n) { note('r', n); return __libc_realloc(p, n); }
void *memalign(size_t a, size_t n) { note('a', n); return __libc_memalign(a, n); }
void *aligned_alloc(size_t a, size_t n) { note('a', n); return __libc_memalign(a, n); }
int posix_memalign(void **p, size_t a, size_t n) { note('a', n); *p = __libc_memalign(a, n); return *p ? 0 : 12; }
void free(void *p) { if (p) note('f', 0); __libc_free(p); }
