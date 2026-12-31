ARG PERF
FROM ${PERF} AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates cmake make gcc g++ pkg-config perl libssl-dev zlib1g-dev
RUN git init -q /src && cd /src \
 && git fetch -q --depth 1 https://github.com/h2o/h2o.git 52a347613224200d184b8272815bc5fa8cdd5878 \
 && git checkout -q FETCH_HEAD \
 && git submodule update -q --init --recursive --depth 1
RUN cmake -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release -DWITH_MRUBY=off \
 && make -s -C /src/build -j"$(nproc)" h2o \
 && install -s /src/build/h2o /usr/local/bin/h2o

FROM ${PERF}
COPY --from=build /usr/local/bin/h2o /usr/local/bin/
COPY --from=build /src/share/h2o /usr/local/share/h2o
RUN h2o --version
