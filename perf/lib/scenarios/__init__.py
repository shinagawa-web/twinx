"""What is measured: a scenario for each feature, level with nginx or not, so that a
regression in it shows. See docs/performance.md.

Each group is a file here, named as the group, with its SCENARIOS and its ORDER among the
groups. A file added is found by itself. What the groups share is in shared.py.

Each scenario has:

group     which job it runs in, from the file's name; servers compared are always compared within one.
feature   what of twinx it is there for.
kind      "load": requests are made as fast as they are answered, with tool:
            "wrk" (the default) against path, connections at once, with keep-alive or
              Connection: close on every request (close), headers, and post (64 KB) or
              chunked (1 MB POSTs, in chunks).
            "h2load" with streams at once on each connection, headers, and post; literal
              has every header sent in full, requests is how many each connection makes before
              h2load is run again with new ones, and h3 is over HTTP/3, for "first" too.
            "s_time", openssl's, a process on each load CPU that makes connections one
              after another, and a request on each: resumed or not, with a client's cert
              (its name in /work) or not.
            "websocket" (perf/lib/websocket.py): connections that send 125 bytes and wait
              for them to come back.
            "udp" (perf/lib/udp.py): clients that send 100 bytes in a datagram and wait for it to come back.
            proxy_protocol: wrk sends the PROXY protocol's line ahead of each request; with close.
            reload: the server is told to reload every 0.7 s meanwhile.
            seconds and rounds, when not the usual.
          "slow": the load of the first scenario beside SLOW connections that send a
            header line a second.
          "beside": a load whose latency is measured beside another (beside) on the server.
          "first": the time to the first byte of one request on a connection of its own.
          "memory": a client of perf/lib/clients.py (readers, uploaders or idle), count of it.
before, http, server, listen
          what its configuration has in those places (before: ahead of the servers); @prefix@ is the server's directory.
stream    before and server are in a stream block, and there is no http block.
https     the load is over TLS though listen has no ssl.
files     what is in that directory: a size, or text; gzipped has a .gz of it beside.
log       the access log the configuration writes.
expect    the answer nginx must give for the scenario to measure what it is named for:
          the status, the body's length, the HTTP version, and headers by name. ANY is
          whatever nginx gives. The other servers must give what nginx gave.
nginx_too  what nginx must give besides, and the others need not.
primed    the request is made once before the check, so that the check and the load find
          what it left in the cache.
direct    the port of an upstream loaded directly too, so the latency the proxy adds
          can be read.
accepts   the port to ask how many connections the upstreams accepted.
body      what h2load posts, when not 64 KB.
backend   a program of perf/lib and its arguments, started for the scenarios that name it: it
          prints "ready" once it listens. Its ports must be in reserved_ports of perf/run.sh, or an
          outgoing connection can take them.
workers   worker_processes of the servers, and the CPUs they get, when not 1; the load gets the others.
load_cpus how many of the other CPUs the load and the upstreams get, the last ones, when not all.
scales_to the name of the scenario that is the same but for the servers' CPUs, to compare it with.
host      in the URL and SNI, when not 127.0.0.1.
"""

from importlib import import_module
from pkgutil import iter_modules

from .shared import *


def load():
    modules = {m.name: import_module(f"{__name__}.{m.name}") for m in iter_modules(__path__) if m.name != "shared"}
    return dict(sorted(modules.items(), key=lambda item: (item[1].ORDER, item[0])))


MODULES = load()
GROUPS = list(MODULES)
SCENARIOS = [{"group": name, "kind": "load", "connections": 64, **s}
             for name, module in MODULES.items() for s in module.SCENARIOS]
