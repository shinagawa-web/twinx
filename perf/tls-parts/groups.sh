#!/usr/bin/env bash
cat > /tmp/n.conf <<X
error_log stderr; pid /tmp/n.pid; events {} http { access_log off; client_body_temp_path /tmp/a; proxy_temp_path /tmp/b; fastcgi_temp_path /tmp/c; uwsgi_temp_path /tmp/d; scgi_temp_path /tmp/e;
server { listen 127.0.0.1:8443 ssl; ssl_certificate /s/c.pem; ssl_certificate_key /s/k.pem; location = /return { return 200 "ok\n"; } } }
X
sed 's/8443/8444/; s/n.pid/t.pid/' /tmp/n.conf > /tmp/t.conf
nginx -c /tmp/n.conf; (timeout 20 /s/twinx -c /tmp/t.conf >/tmp/t.log 2>&1 &) ; sleep 1; head -3 /tmp/t.log
for p in 8443 8444; do echo "port $p"; timeout 5 openssl s_client -connect 127.0.0.1:$p </dev/null 2>&1 | grep -iE "^New|Cipher is|group|temp key|hrr|refused|Early"; done
