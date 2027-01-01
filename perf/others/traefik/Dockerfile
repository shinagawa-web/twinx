ARG PERF
FROM traefik:v3.8.3@sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09 AS traefik

FROM ${PERF}
COPY --from=traefik /usr/local/bin/traefik /usr/local/bin/
RUN traefik version
