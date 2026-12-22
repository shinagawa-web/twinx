"""The application behind the site of scenarios/site.py.

    python3 /perf/site_app.py <port> <directory>

Prints a line once it listens. It is an nginx that answers any path with the same HTML page of
about 40 KB, a shop's list of products, with the headers an application gives.
"""

import os
import socket
import subprocess
import sys
import time

PORT, DIRECTORY = int(sys.argv[1]), sys.argv[2]

CONF = f"""daemon off;
pid {DIRECTORY}/nginx.pid;
error_log {DIRECTORY}/error.log warn;
worker_processes 2;
events {{ worker_connections 8192; }}
http {{
    access_log off;
    sendfile on;
    client_body_temp_path {DIRECTORY}/client_body_temp;
    proxy_temp_path {DIRECTORY}/proxy_temp;
    fastcgi_temp_path {DIRECTORY}/fastcgi_temp;
    uwsgi_temp_path {DIRECTORY}/uwsgi_temp;
    scgi_temp_path {DIRECTORY}/scgi_temp;
    server {{
        listen 127.0.0.1:{PORT} reuseport;
        root {DIRECTORY}/html;
        types {{ }}
        default_type "text/html; charset=utf-8";
        etag off;
        location = /_status {{ stub_status; }}
        location / {{
            add_header Cache-Control "private, no-cache";
            add_header X-Forwarded-Proto-Seen $http_x_forwarded_proto;
            add_header Set-Cookie "session=7d1f0c52a94e4b0c8f3b6a1e2d5c9087; Path=/; HttpOnly; Secure; SameSite=Lax";
            rewrite ^ /page.html break;
        }}
    }}
}}
"""

NAMES = ("Walnut desk", "Reading lamp", "Linen curtain", "Oak bookshelf", "Wool blanket", "Ceramic vase", "Steel kettle",
         "Cotton rug", "Folding chair", "Wall clock", "Glass carafe", "Leather stool", "Bamboo tray")
WORDS = ("solid", "handmade", "for small rooms", "in three colours", "easy to clean", "with a matte finish", "two year warranty",
         "ships flat", "made in Nagano", "water resistant", "natural oil", "spare parts available")


def item(i):
    name = NAMES[i * 7 % len(NAMES)]
    text = ", ".join(WORDS[(i * k + k) % len(WORDS)] for k in (1, 5, 7))
    slug = name.lower().replace(" ", "-")
    return f"""      <li class="product" id="p{1000 + i * 37}">
        <a href="/products/{slug}-{1000 + i * 37}"><img src="/assets/img/{slug}-{i * 7919 % 9973:04d}.jpg" alt="{name}" width="320" height="240" loading="lazy"></a>
        <h2>{name} {i * 31 % 90 + 10}</h2>
        <p>{name}, {text}.</p>
        <p class="price">&yen;{(i * 7919 % 480 + 20) * 100:,} <span class="stock">{i * 13 % 40} left</span></p>
      </li>
"""


def page():
    head = """<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Furniture and home goods - page 2</title>
    <link rel="stylesheet" href="/assets/site.css">
    <script src="/assets/site.js" defer></script>
  </head>
  <body>
    <nav><a href="/">Home</a> <a href="/products">Products</a> <a href="/cart">Cart</a> <a href="/account">Account</a></nav>
    <ul class="products">
"""
    return head + "".join(item(i) for i in range(96)) + "    </ul>\n  </body>\n</html>\n"


def main():
    os.makedirs(f"{DIRECTORY}/html", exist_ok=True)
    with open(f"{DIRECTORY}/html/page.html", "w") as f:
        f.write(page())
    with open(f"{DIRECTORY}/nginx.conf", "w") as f:
        f.write(CONF)
    nginx = subprocess.Popen(["/usr/sbin/nginx", "-c", f"{DIRECTORY}/nginx.conf", "-e", f"{DIRECTORY}/error.log"])
    while True:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            if nginx.poll() is not None:
                raise SystemExit("the application did not start")
            time.sleep(0.05)
    print("ready", flush=True)
    nginx.wait()


if __name__ == "__main__":
    main()
