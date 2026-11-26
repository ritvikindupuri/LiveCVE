#!/bin/sh
# HTTP client loop for the LiveCVE demo. Runs inside busybox, which shares the
# target container's network, so 127.0.0.1 is the target.
# Usage: http-loop.sh COUNT BASE_URL PATH [PATH ...]
# Prints one line per path and status code, for example "200 x GET / -> 200".
n=$1
base=$2
shift 2
i=0
while [ "$i" -lt "$n" ]; do
  for p in "$@"; do
    code=$(wget -S -q -O /dev/null "$base$p" 2>&1 | sed -n 's/^ *HTTP\/[0-9.]* \([0-9][0-9]*\).*/\1/p' | tail -n 1)
    echo "GET $p -> ${code:-no response}"
  done
  i=$((i + 1))
done | sort | uniq -c | sed 's/^ *\([0-9]*\) /[workload] \1 x /'
