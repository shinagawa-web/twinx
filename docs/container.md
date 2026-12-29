# The container image

`ghcr.io/shinagawa-web/twinx:<tag>` runs twinx. Its files are where the official `nginx` image has them, so the same mounts and environment variables work. Each release publishes it (`.github/workflows/release.yml`, from `packaging/docker/Dockerfile`), and `latest` is the highest version tag. It is built for `linux/amd64` and `linux/arm64`, on Debian trixie-slim.

## What is in it

| Path | What it is |
|---|---|
| `/usr/sbin/twinx` | the server, started as `twinx -g "daemon off;"` |
| `/etc/nginx/nginx.conf` | the official image's main configuration, unchanged: `user nginx`, `worker_processes auto`, `pid /run/nginx.pid`, and `include /etc/nginx/conf.d/*.conf` |
| `/etc/nginx/conf.d/default.conf` | the official image's server on port 80, unchanged |
| `/etc/nginx/mime.types` | the MIME types |
| `/etc/nginx/fastcgi_params` | nginx's FastCGI parameters, for `include fastcgi_params;` |
| `/usr/lib/nginx/modules`, `/etc/nginx/modules` | the official nginx 1.30.6 image's dynamic modules, for the same arch, and the link to them, so `load_module modules/ngx_http_geoip_module.so;` finds its file as in nginx; twinx only checks the file and loads nothing, as its modules are built in |
| `/usr/share/doc/twinx/nginx*.copyright` | the copyright and licence files of the official image's `nginx` and `nginx-module-*` packages those modules come from |
| `/usr/share/nginx/html` | the default `index.html` and `50x.html` |
| `/var/log/nginx/access.log`, `error.log` | links to `/dev/stdout` and `/dev/stderr`, so `docker logs` shows both |
| `/var/cache/nginx` | the directories for request bodies and proxied responses written to disk |
| `/docker-entrypoint.sh`, `/docker-entrypoint.d/` | the official image's entrypoint and scripts |

The workers run as the user and group `nginx` (uid and gid 101). twinx reads `/etc/nginx/nginx.conf` without `-c`.

With `gzip on`, each worker keeps gzipped static files in memory and sends them again until the file changes: at most 16 MB for each worker, and no result over 1 MB. Count that in when you limit the container's memory.

The entrypoint runs the scripts in `/docker-entrypoint.d/` before twinx starts, as in the official image: it adds `listen [::]:80` to an unchanged `default.conf` where IPv6 is available, writes templates with `envsubst`, and honours `NGINX_ENTRYPOINT_QUIET_LOGS`, `NGINX_ENTRYPOINT_LOCAL_RESOLVERS` and `NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE`. Scripts added to `/docker-entrypoint.d/` run too.

## Running it

The default page on port 8080:

```
docker run -d --name web -p 8080:80 ghcr.io/shinagawa-web/twinx:<tag>
```

Your own pages, or your own server in place of the default one:

```
docker run -d -p 8080:80 -v /some/content:/usr/share/nginx/html:ro ghcr.io/shinagawa-web/twinx:<tag>
docker run -d -p 8080:80 -v $PWD/site.conf:/etc/nginx/conf.d/default.conf:ro ghcr.io/shinagawa-web/twinx:<tag>
```

Templates: each `/etc/nginx/templates/*.template` is written to `/etc/nginx/conf.d/` with its environment variables replaced, so a `default.conf.template` holding `listen ${NGINX_PORT};` becomes `default.conf` holding `listen 80;`:

```
docker run -d -p 8080:80 -v $PWD/templates:/etc/nginx/templates:ro -e NGINX_PORT=80 ghcr.io/shinagawa-web/twinx:<tag>
```

`NGINX_ENVSUBST_TEMPLATE_DIR`, `NGINX_ENVSUBST_TEMPLATE_SUFFIX`, `NGINX_ENVSUBST_OUTPUT_DIR` and `NGINX_ENVSUBST_FILTER` change this as they do in the official image.

Testing the configuration and reloading it in a running container:

```
docker exec web twinx -t
docker exec web twinx -s reload
```

`docker stop` sends SIGQUIT, and twinx finishes the requests in progress before it exits, as nginx does.

## Checking and explaining a configuration

Since v0.7.0 the image has `twinx check` and `twinx explain` ([check.md](check.md), [explain.md](explain.md)), so they can be run on a configuration on your machine without installing twinx:

```
docker run --rm --entrypoint twinx -v "$PWD/site.conf:/site.conf:ro" ghcr.io/shinagawa-web/twinx:v0.13.0 check /site.conf
docker run --rm --entrypoint twinx -v "$PWD/site.conf:/site.conf:ro" ghcr.io/shinagawa-web/twinx:v0.13.0 explain /site.conf GET http://example.com/
```

`--entrypoint twinx` runs twinx without `/docker-entrypoint.sh`. The entrypoint runs its scripts for any command that starts with `twinx`, so without it the output would begin with the entrypoint's setup lines, and it would edit `default.conf` first.

File names in the output are the paths inside the container, such as `/site.conf:9`. To have them as on your machine, mount the directory and run from it with `-w`:

```
docker run --rm --entrypoint twinx -v "$PWD:/work:ro" -w /work ghcr.io/shinagawa-web/twinx:v0.13.0 check site.conf
```

which prints `site.conf:9`.

In a running container, `docker exec web twinx check /etc/nginx/nginx.conf` checks the configuration it serves.

## What differs from the nginx image

- The command is `twinx`. There is no `nginx` and no `nginx-debug` in the image, so a `CMD` or `docker exec` that names them has to name `twinx` instead (`CMD ["twinx", "-g", "daemon off;"]`).
- Of the files the official image has in `/etc/nginx`, only `nginx.conf`, `conf.d/default.conf`, `mime.types`, `fastcgi_params` and the `modules` link are here.
- twinx has no uwsgi or scgi module and no stream module, and refuses a configuration that uses their directives as nginx refuses a directive it does not know. In the official image's examples that means:
  - `uwsgi_temp_path` and `scgi_temp_path` in the docker-library example for running as a user other than root (`pid`, `client_body_temp_path`, `proxy_temp_path` and `fastcgi_temp_path` are fine);
  - stream templates (`*.stream-template`), for which the entrypoint adds a `stream` block to `nginx.conf`.
