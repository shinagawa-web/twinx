#!/bin/sh
twinx=/usr/local/bin/twinx
prefix=
conf=
prev=
for arg in "$@"; do
  case "$prev" in
    -p) prefix=$arg ;;
    -c) conf=$arg ;;
  esac
  prev=$arg
done
if [ -n "$conf" ] && [ -d /checks ]; then
  case "$conf" in
    /*) file=$conf ;;
    *) file=$prefix$conf ;;
  esac
  n=0
  while ! mkdir "/checks/$n" 2>/dev/null; do n=$((n + 1)); done
  printf '%s' "$prefix" > "/checks/$n/prefix"
  (cd "${prefix:-.}" && "$twinx" check ${prefix:+-p "$prefix"} "$file") > "/checks/$n/notes" 2>&1
  echo $? > "/checks/$n/status"
fi
exec "$twinx" "$@"
