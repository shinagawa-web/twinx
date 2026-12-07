#!/usr/bin/env bash
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: scripts/run.sh <command> [args ...]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)

if [ "$(uname -s)" = Linux ]; then
  if ! docker info >/dev/null 2>&1; then
    sudo_cmd=""
    [ "$(id -u)" -eq 0 ] || sudo_cmd="sudo -n"
    $sudo_cmd sh -c 'nohup dockerd >/tmp/dockerd.log 2>&1 &' || true
    for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
    docker info >/dev/null 2>&1 || { echo "run.sh: Docker is not available (see /tmp/dockerd.log)" >&2; exit 2; }
  fi
  cd "$root"
  mkdir -p results
  exec "$@"
fi

vm=${VM:-twinx} dir=${VM_DIR:-twinx}
if [[ ! "$dir" =~ ^[A-Za-z0-9._-]+$ || "$dir" == *..* || "$dir" == . ]]; then
  echo "run.sh: VM_DIR must be a directory name in the VM's home, without / or ..: $dir" >&2
  exit 2
fi
set +e
(cd "$root" && git ls-files -z -co --exclude-standard | COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf -) |
  limactl shell "$vm" -- bash -lc '
    d=~/"$1"; shift
    mkdir -p "$d"
    find "$d" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
    tar -C "$d" -xf - && cd "$d" && mkdir -p results && "$@"' bash "$dir" "$@"
rc=${PIPESTATUS[1]}
set -e
mkdir -p "$root/results"
limactl shell "$vm" -- sh -c 'tar -C ~/"$1"/results -cf - .' sh "$dir" | tar -C "$root/results" -xf -
exit "$rc"
