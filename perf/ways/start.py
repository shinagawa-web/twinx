#!/usr/bin/env python3
import fcntl
import os
import re
import select
import socket
import struct
import sys

SO_BUSY_POLL = 46
EPIOCSPARAMS = 0x40088A01

prefix = sys.argv[sys.argv.index("-p") + 1]
port = int(re.search(r"listen 127\.0\.0\.1:(\d+)", open(f"{prefix}/conf/nginx.conf").read())[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if v := os.environ.get("START_SO_BUSY_POLL"):
    s.setsockopt(socket.SOL_SOCKET, SO_BUSY_POLL, int(v))
if v := os.environ.get("START_DEFER_ACCEPT"):
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, int(v))
s.bind(("127.0.0.1", port))
s.listen(511)
s.setblocking(False)
os.dup2(s.fileno(), 0)
os.environ["TRIAL_LISTENER_STDIN"] = "1"
if v := os.environ.get("START_EPOLL_BUSY_POLL"):
    ep = select.epoll()
    fcntl.ioctl(ep.fileno(), EPIOCSPARAMS, struct.pack("=IHBB", int(v), 8, 0, 0))
    os.dup2(ep.fileno(), 1)
    os.environ["TRIAL_EPOLL_STDOUT"] = "1"
os.execv("/twinx/twinx", ["twinx"] + sys.argv[1:])
