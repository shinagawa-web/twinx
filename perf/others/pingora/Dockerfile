ARG PERF
FROM rust@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37 AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake make perl
WORKDIR /src
COPY Cargo.toml Cargo.lock main.rs ./
RUN cargo build --release --locked

FROM ${PERF}
COPY --from=build /src/target/release/pingora-measured /usr/local/bin/
RUN pingora-measured --help
