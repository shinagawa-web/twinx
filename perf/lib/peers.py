"""The servers behind the scenarios of scenarios/balancing.py that choose among several.

    python3 /perf/peers.py <directory> <port>...

Prints a line once all the ports listen. One nginx listens on all of them, and answers
100 bytes with the port that was asked in X-Peer.
"""

import os
import socket
import subprocess
import sys
import time

DIRECTORY, PORTS = sys.argv[1], [int(p) for p in sys.argv[2:]]

CONF = f"""daemon off;
pid {DIRECTORY}/nginx.pid;
error_log {DIRECTORY}/error.log warn;
worker_processes 2;
events {{ worker_connections 8192; }}
http {{
    access_log off;
    client_body_temp_path {DIRECTORY}/client_body_temp;
    proxy_temp_path {DIRECTORY}/proxy_temp;
    fastcgi_temp_path {DIRECTORY}/fastcgi_temp;
    uwsgi_temp_path {DIRECTORY}/uwsgi_temp;
    scgi_temp_path {DIRECTORY}/scgi_temp;
    server {{
        {" ".join(f"listen 127.0.0.1:{p} reuseport;" for p in PORTS)}
        location = /_status {{ stub_status; }}
        location / {{ add_header X-Peer $server_port; return 200 "{'b' * 100}"; }}
    }}
}}
"""


def main():
    os.makedirs(DIRECTORY, exist_ok=True)
    with open(f"{DIRECTORY}/nginx.conf", "w") as f:
        f.write(CONF)
    nginx = subprocess.Popen(["/usr/sbin/nginx", "-c", f"{DIRECTORY}/nginx.conf", "-e", f"{DIRECTORY}/error.log"])
    for port in PORTS:
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if nginx.poll() is not None:
                    raise SystemExit("the peers did not start")
                time.sleep(0.05)
    print("ready", flush=True)
    nginx.wait()


if __name__ == "__main__":
    main()
