i=0
while [ $i -lt 1000 ]; do
  echo "ok $i" > conf/$i.txt
  i=$((i + 1))
done
echo ok > conf/default.txt
