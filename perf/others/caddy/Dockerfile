ARG PERF
FROM caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7 AS caddy

FROM ${PERF}
COPY --from=caddy /usr/bin/caddy /usr/local/bin/
RUN caddy version
