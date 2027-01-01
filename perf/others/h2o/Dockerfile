ARG PERF
FROM ${PERF} AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates cmake make gcc g++ pkg-config perl libssl-dev zlib1g-dev
RUN git init -q /src && cd /src \
 && git fetch -q --depth 1 https://github.com/h2o/h2o.git 52a347613224200d184b8272815bc5fa8cdd5878 \
 && git checkout -q FETCH_HEAD \
 && git submodule update -q --init --recursive --depth 1
RUN cmake -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release -DWITH_MRUBY=off \
 && make -s -C /src/build -j"$(nproc)" h2o \
 && install /src/build/h2o /usr/local/bin/h2o

FROM ${PERF}
COPY --from=build /usr/local/bin/h2o /usr/local/bin/
COPY --from=build /src/share/h2o /usr/local/share/h2o
RUN h2o --version
RUN apt-get update && apt-get install -y --no-install-recommends strace libc6-dbg
RUN version() { dpkg-query -W -f '${Version}' "$1"; }; \
    . /etc/os-release; \
    curl -fsSo /etc/apt/keyrings/nginx-study.asc https://nginx.org/keys/nginx_signing.key \
      && for line in mainline/debian debian; do \
           echo "deb [signed-by=/etc/apt/keyrings/nginx-study.asc] https://nginx.org/packages/$line/ $VERSION_CODENAME nginx"; \
         done > /etc/apt/sources.list.d/nginx-study.list; \
    for suite in "$VERSION_CODENAME-debug" "$VERSION_CODENAME-proposed-updates-debug"; do \
      echo "deb http://deb.debian.org/debian-debug $suite main"; \
    done > /etc/apt/sources.list.d/debug-study.list; \
    apt-get update || true; \
    : > /symbols.txt; \
    for pair in nginx:nginx-dbg libssl3t64:libssl3t64-dbgsym; do \
      package=${pair%%:*} debug=${pair##*:}; \
      if apt-get install -y --no-install-recommends "$debug=$(version "$package")"; then \
        echo "$debug $(version "$package") installed" >> /symbols.txt; \
      else \
        echo "$debug $(version "$package") not available: only the exported symbols of $package have names" >> /symbols.txt; \
      fi; \
    done; \
    cat /symbols.txt
RUN h2o --version && nginx -v && strace -V | head -1
