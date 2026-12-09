name=$1
shift
: > /tmp/h3marks
chmod 666 /tmp/h3marks
for i in 1 2 3 4 5; do
  echo "MARK run $i $name"
  rm -f /tmp/h3stop
  perl /trace/sample.pl & sampler=$!
  timeout 60 perl -Ilib -I/trace -MH3Trace tap.pl "$name" 2>/tmp/h3err | grep -E '^(not )?ok' | sed 's/^/MARK tap /'
  touch /tmp/h3stop
  wait $sampler
  sort -s -k2,2n /tmp/h3marks
  : > /tmp/h3marks
  tail -3 /tmp/h3err | sed 's/^/MARK err /'
  if [ -d /testdir ]; then rm -rf /testdir/*; fi
done >&2
"$@"
