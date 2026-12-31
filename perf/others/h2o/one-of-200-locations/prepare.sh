i=0
while [ $i -lt 200 ]; do
  echo "ok $i" > conf/$i.txt
  i=$((i + 1))
done
