# twinx in place of nginx in docker-compose

The image `ghcr.io/shinagawa-web/twinx:<tag>` has its files where the official `nginx` image has them ([container.md](container.md)), so a compose file written for `nginx:1.30.6` runs twinx when only its `image:` line changes. The volumes stay the same. Below are three such files: a static site, a proxy to an app, and PHP-FPM.

## The image

`<tag>` is the next release. Until then, build the image from main, in a clone of this repository, on Linux with Docker:

```
git clone https://github.com/shinagawa-web/twinx && cd twinx
docker run --rm -v "$PWD:/src" -w /src rust:1.100-slim-bookworm cargo build --release --locked
mkdir -p dist && cp target/release/twinx dist/twinx-main-$(uname -m)-linux-gnu
docker build -f packaging/docker/Dockerfile -t twinx:main .
```

and write `twinx:main` where the files below have `ghcr.io/shinagawa-web/twinx:<tag>`.

## A static site

In an empty directory, `compose.yaml`:

```yaml
services:
  web:
    image: nginx:1.30.6
    # image: ghcr.io/shinagawa-web/twinx:<tag>
    ports:
      - "8080:80"
    volumes:
      - ./default.conf:/etc/nginx/conf.d/default.conf:ro
      - ./html:/usr/share/nginx/html:ro
```

`default.conf`:

```nginx
server {
    listen 80;
    server_name localhost;
    root /usr/share/nginx/html;
    index index.html;

    location / {
        try_files $uri $uri/ =404;
    }
}
```

and `html/index.html`:

```
mkdir html && echo '<h1>Hello</h1>' > html/index.html
```

## A proxy to an app

`compose.yaml`, with `traefik/whoami` as the app, which answers with the request it got:

```yaml
services:
  web:
    image: nginx:1.30.6
    # image: ghcr.io/shinagawa-web/twinx:<tag>
    ports:
      - "8080:80"
    volumes:
      - ./default.conf:/etc/nginx/conf.d/default.conf:ro
    depends_on:
      - app
  app:
    image: traefik/whoami
```

`default.conf`:

```nginx
server {
    listen 80;
    server_name localhost;

    location / {
        proxy_pass http://app:80;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## PHP-FPM

`compose.yaml`:

```yaml
services:
  web:
    image: nginx:1.30.6
    # image: ghcr.io/shinagawa-web/twinx:<tag>
    ports:
      - "8080:80"
    volumes:
      - ./default.conf:/etc/nginx/conf.d/default.conf:ro
      - ./src:/var/www/html:ro
    depends_on:
      - php
  php:
    image: php:8-fpm
    volumes:
      - ./src:/var/www/html:ro
```

`default.conf`:

```nginx
server {
    listen 80;
    server_name localhost;
    root /var/www/html;
    index index.php;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        try_files $uri =404;
        fastcgi_pass php:9000;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
}
```

and `src/index.php`:

```
mkdir src && echo '<?php echo "Hello from PHP ", PHP_VERSION, "\n";' > src/index.php
```

## Running and explaining

In each directory:

```
docker compose up -d
curl -i http://localhost:8080/
docker compose down
```

With the twinx image, `twinx explain` in the running container says where a request goes, from the configuration it serves:

```
docker compose exec web twinx explain /etc/nginx/nginx.conf GET http://localhost/
```

For the static site it names the server and the location; for the proxy, also the upstream and the request headers sent to it; for PHP-FPM, the FastCGI server and the parameters. `docker compose exec web twinx check /etc/nginx/nginx.conf` lists what twinx would leave out. The output is described in [explain.md](explain.md) and [check.md](check.md).
