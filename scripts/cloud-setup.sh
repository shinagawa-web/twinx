#!/usr/bin/env bash
set -euo pipefail

sudo=""
[ "$(id -u)" -eq 0 ] || sudo=sudo

export DEBIAN_FRONTEND=noninteractive
packages=(build-essential pkg-config perl python3 mold libpcre2-dev zlib1g-dev)
$sudo apt-get update
$sudo apt-get install -y "${packages[@]}"
if apt-cache show sccache >/dev/null 2>&1; then
  $sudo apt-get install -y sccache || echo "cloud-setup: sccache install failed; building without it"
else
  echo "cloud-setup: no sccache package; building without it"
fi

case "$(uname -m)" in
  x86_64) target=x86_64-unknown-linux-gnu ;;
  aarch64 | arm64) target=aarch64-unknown-linux-gnu ;;
  *) target="" ;;
esac

cargo_home=${CARGO_HOME:-$HOME/.cargo}
mkdir -p "$cargo_home"
{
  if command -v sccache >/dev/null 2>&1; then
    printf '[build]\nrustc-wrapper = "sccache"\n\n'
  fi
  if [ -n "$target" ] && command -v mold >/dev/null 2>&1; then
    printf '[target.%s]\nrustflags = ["-C", "link-arg=-fuse-ld=mold"]\n\n' "$target"
  fi
  printf '[profile.dev]\ndebug = "line-tables-only"\n'
} >"$cargo_home/config.toml.tmp"
mv "$cargo_home/config.toml.tmp" "$cargo_home/config.toml"
cat "$cargo_home/config.toml"

if ! docker info >/dev/null 2>&1; then
  $sudo rm -f /var/run/docker.pid /var/run/docker.sock \
    /var/run/docker/containerd/containerd.pid /run/docker/containerd/containerd.pid \
    /var/run/docker/containerd/containerd.sock /var/run/docker/containerd/containerd.sock.ttrpc \
    /var/run/docker/containerd/containerd-debug.sock
  nohup dockerd >/tmp/dockerd.log 2>&1 &
  for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
fi
docker pull nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
docker pull rust@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37
cargo --version
python3 --version
