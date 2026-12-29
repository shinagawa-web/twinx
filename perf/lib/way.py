#!/usr/bin/env python3
import os
import re
import socket
import sys

way, _, short = os.path.basename(sys.argv[0]).partition(".")
args = sys.argv[1:]
if way == "zerocopy":
    conf = open(args[args.index("-p") + 1] + "/conf/nginx.conf").read()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.setsockopt(socket.SOL_SOCKET, 60, 1)
    listener.bind(("127.0.0.1", int(re.search(r"listen 127\.0\.0\.1:(\d+)", conf)[1])))
    listener.listen(511)
    listener.setblocking(False)
    os.dup2(listener.fileno(), 0)
os.execve("/twinx/ways", ["twinx"] + args, {**os.environ, "WAY": way, **({"SHORT_STOPS": "1"} if short else {})})
