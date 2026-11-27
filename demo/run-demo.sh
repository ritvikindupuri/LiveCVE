#!/usr/bin/env bash
# LiveCVE demo: three deliberately old images, each under a real workload, traced with eBPF.
# A fourth run repeats nginx with the /proc maps fallback for comparison.
# After those scans, the two nginx reports are merged with livecve merge.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$HOME/.cache/livecve-trivy}"
export TMPDIR="${TMPDIR:-$HOME/.cache/tmp}"
mkdir -p "$TMPDIR"

if [[ ! -x .venv/bin/livecve ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -e ".[test]"
fi
LC=.venv/bin/livecve
EX="$ROOT/examples"
mkdir -p "$EX"

echo "=== LiveCVE version ==="
$LC --version

# Optional arguments pick runs: ./demo/run-demo.sh nginx redis
# ./demo/run-demo.sh nginx-merged rebuilds the merged report from saved JSON only.
ONLY=("$@")
if [[ ${#ONLY[@]} -eq 1 && "${ONLY[0]}" == "nginx-merged" ]]; then
  echo "=== nginx-merged: combine eBPF and fallback reports ==="
  $LC merge "$EX/nginx/livecve.json" "$EX/nginx-fallback/livecve.json" \
    --out "$EX/nginx-merged" --no-color --top 15 | tee "$EX/nginx-merged-run.txt"
  exit 0
fi

echo "=== Images ==="
docker build -q -t livecve-tracer:local demo/tracer
docker build -q -t livecve-demo-pyapp:old demo/pyapp
docker pull -q nginx:1.21.0
docker pull -q redis:6.2.0
docker pull -q busybox:latest

# The HTTP clients run demo/workloads/http-loop.sh inside busybox. Keeping the loop in a
# script file avoids nested shell quoting, and the script prints the status codes it got,
# so the run log proves the traffic reached the target.
WL="$ROOT/demo/workloads"
HTTP_NGINX="docker run --rm --network container:{cid} -v $WL:/w:ro busybox:latest sh /w/http-loop.sh 200 http://127.0.0.1 / /missing"
REDIS_BENCH='docker run --rm --network container:{cid} redis:6.2.0 redis-benchmark -q -n 5000 -t set,get,incr,lpush,lpop 2>&1 | tr "\r" "\n" | grep "requests per second" | sed "s/^/[workload] /"'
HTTP_PYAPP="docker run --rm --network container:{cid} -v $WL:/w:ro busybox:latest sh /w/http-loop.sh 100 http://127.0.0.1:8000 /health /parse"

run() {  # name image mode workload label
  echo "=== $1: $2 ($3) ==="
  local args=(scan "$2" --mode "$3" --duration 45 --top 15 --workload "$4" --label "$5" --out "$EX/$1")
  if [[ "${DEMO_COLOR:-0}" == 1 ]]; then
    # On-screen runs: keep colors in the terminal and save a plain copy of the same output.
    SHELL=/bin/bash script -qefc "$(printf '%q ' "$LC" "${args[@]}")" /dev/null | tee "$EX/$1-run.raw"
    sed 's/\x1b\[[0-9;]*m//g; s/\r$//' "$EX/$1-run.raw" > "$EX/$1-run.txt"
    rm -f "$EX/$1-run.raw"
  else
    $LC "${args[@]}" --no-color | tee "$EX/$1-run.txt"
  fi
}

# Optional arguments pick runs: ./demo/run-demo.sh nginx redis
want() { [[ ${#ONLY[@]} -eq 0 ]] || [[ " ${ONLY[*]} " == *" $1 "* ]]; }

want nginx          && run nginx          nginx:1.21.0           ebpf     "$HTTP_NGINX"  "busybox wget: 200 x GET / and 200 x GET /missing"
want redis          && run redis          redis:6.2.0            ebpf     "$REDIS_BENCH" "redis-benchmark: 5000 x SET, GET, INCR, LPUSH, LPOP"
want pyapp          && run pyapp          livecve-demo-pyapp:old ebpf     "$HTTP_PYAPP"  "busybox wget: 100 x GET /health and 100 x GET /parse"
want nginx-fallback && run nginx-fallback nginx:1.21.0           procmaps "$HTTP_NGINX"  "busybox wget: 200 x GET / and 200 x GET /missing"

if [[ ${#ONLY[@]} -eq 0 && -f "$EX/nginx/livecve.json" && -f "$EX/nginx-fallback/livecve.json" ]]; then
  echo "=== nginx-merged: combine eBPF and fallback reports ==="
  $LC merge "$EX/nginx/livecve.json" "$EX/nginx-fallback/livecve.json" \
    --out "$EX/nginx-merged" --no-color --top 15 | tee "$EX/nginx-merged-run.txt"
fi

if [[ ${#ONLY[@]} -gt 0 ]]; then exit 0; fi

echo "=== Unit tests ==="
.venv/bin/pytest -q

echo "=== Demo complete ==="
ls -la "$EX"
