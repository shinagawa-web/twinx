import sys

root = sys.argv[1]


def edit(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        if text.count(old) != 1:
            raise SystemExit(f"{path}: {text.count(old)} of {old!r}")
        text = text.replace(old, new)
    open(path, "w").write(text)


edit(f"{root}/src/wrk.h", [("    uint64_t pending;\n", """    uint64_t pending;
    uint64_t id;
    uint64_t made;
    uint64_t seq;
    uint64_t opened;
    uint64_t tcp;
""")])
edit(f"{root}/src/wrk.c", [
    ('#include "main.h"\n', """#include "main.h"
#include <netinet/tcp.h>

static int quick = -1;

static void ack_now(connection *c) {
    if (quick < 0) quick = getenv("WRK_QUICKACK") != NULL;
    int on = 1;
    if (quick && c->seq < 3) setsockopt(c->fd, IPPROTO_TCP, TCP_QUICKACK, &on, sizeof(on));
}

typedef struct { char kind; uint64_t id, made, seq, a, b, c, d; } logged;
#define LOGGED 400000
static logged logs[LOGGED];
static uint64_t logs_used, next_id;
static uint64_t time_us();

static void note(char kind, connection *c, uint64_t p, uint64_t q, uint64_t r, uint64_t s) {
    uint64_t i = __sync_fetch_and_add(&logs_used, 1);
    if (i < LOGGED) logs[i] = (logged) { kind, c->id, c->made, c->seq, p, q, r, s };
}
"""),
    ("        c->thread = thread;\n", "        c->thread = thread;\n        c->id = __sync_fetch_and_add(&next_id, 1);\n"),
    ("    fd = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);\n",
     "    c->made++;\n    c->seq = 0;\n    c->tcp = 0;\n    c->opened = time_us();\n"
     "    fd = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);\n"),
    ("    switch (sock.connect(c, cfg.host)) {\n",
     "    if (!c->tcp) c->tcp = time_us();\n    switch (sock.connect(c, cfg.host)) {\n"),
    ("    http_parser_init(&c->parser, HTTP_RESPONSE);\n    c->written = 0;\n",
     "    note('h', c, c->opened, c->tcp, time_us(), c->ssl ? SSL_session_reused(c->ssl) : 0);\n"
     "    http_parser_init(&c->parser, HTTP_RESPONSE);\n    c->written = 0;\n"),
    ("    if (--c->pending == 0) {\n",
     "    if (--c->pending == 0) {\n        c->seq++;\n"
     "        if (now - c->start >= 2000 || c->seq == 1) note('r', c, c->start, now, 0, 0);\n"),
    ("    c->written += n;\n", "    ack_now(c);\n    c->written += n;\n"),
    ("        switch (sock.read(c, &n)) {\n", "        status got = sock.read(c, &n);\n        ack_now(c);\n        switch (got) {\n"),
    ("    if (complete / cfg.connections > 0) {\n", """    char *path = getenv("WRK_LOG");
    FILE *f = path ? fopen(path, "w") : NULL;
    if (f) {
        fprintf(f, "raw %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64"\\n", start, runtime_us, statistics.latency->count,
                stats_percentile(statistics.latency, 50), stats_percentile(statistics.latency, 99),
                stats_percentile(statistics.latency, 99.9), statistics.latency->max);
        for (uint64_t i = 0; i < logs_used && i < LOGGED; i++) {
            logged *l = &logs[i];
            fprintf(f, "%c %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64"\\n", l->kind, l->id, l->made, l->seq, l->a, l->b, l->c, l->d);
        }
        fclose(f);
    }

    if (complete / cfg.connections > 0) {
"""),
])
