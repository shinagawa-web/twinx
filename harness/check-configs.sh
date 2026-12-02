#!/bin/sh
# TEST_NGINX_BINARY for run_tests.py --check-configs, mounted read-only in the
# container next to twinx. Test::Nginx starts the server as
# "twinx -p <testdir>/ -c nginx.conf ...", after it has written the
# configuration. Whenever this is called with -c, it runs "twinx check" on that
# configuration from the test directory, and keeps the notes and the exit
# status in a new numbered directory under /checks, which run_tests.py reads.
# Then, and for every other call (-V, -v, -s), it runs twinx with the same
# arguments.
#
# It lives outside harness/nginx-tests/ so that the images, whose tags hash
# that directory, stay the same.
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
  # mkdir is atomic, so servers started at once get numbers of their own.
  n=0
  while ! mkdir "/checks/$n" 2>/dev/null; do n=$((n + 1)); done
  printf '%s' "$prefix" > "/checks/$n/prefix"
  (cd "${prefix:-.}" && "$twinx" check "$file") > "/checks/$n/notes" 2>&1
  echo $? > "/checks/$n/status"
fi
exec "$twinx" "$@"
