#!/usr/bin/env bash
# LiveCVE demo: three deliberately old images, each under a real workload, traced with eBPF.
# A fourth run repeats nginx with the /proc maps fallback for comparison.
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

echo "=== Images ==="
docker build -q -t livecve-tracer:local demo/tracer
docker build -q -t livecve-demo-pyapp:old demo/pyapp
docker pull -q nginx:1.21.0
docker pull -q redis:6.2.0
docker pull -q busybox:latest

HTTP_NGINX='docker run --rm --network container:{cid} busybox:latest sh -c "for i in \$(seq 1 200); do wget -q -O /dev/null http://127.0.0.1/; wget -q -O /dev/null http://127.0.0.1/missing 2>/dev/null; done"'
REDIS_BENCH='docker run --rm --network container:{cid} redis:6.2.0 redis-benchmark -q -n 5000 -t set,get,incr,lpush,lpop 2>&1 | tr "\r" "\n" | grep "requests per second"'
HTTP_PYAPP='docker run --rm --network container:{cid} busybox:latest sh -c "for i in \$(seq 1 100); do wget -q -O /dev/null http://127.0.0.1:8000/health; wget -q -O /dev/null http://127.0.0.1:8000/parse; done"'

run() {  # name image mode workload label
  echo "=== $1: $2 ($3) ==="
  $LC scan "$2" --mode "$3" --duration 45 --top 15 --no-color \
    --workload "$4" --label "$5" --out "$EX/$1" | tee "$EX/$1-run.txt"
}

run nginx   nginx:1.21.0           ebpf     "$HTTP_NGINX"  "busybox wget: 200 x GET / and 200 x GET /missing"
run redis   redis:6.2.0            ebpf     "$REDIS_BENCH" "redis-benchmark: 5000 x SET, GET, INCR, LPUSH, LPOP"
run pyapp   livecve-demo-pyapp:old ebpf     "$HTTP_PYAPP"  "busybox wget: 100 x GET /health and 100 x GET /parse"
run nginx-fallback nginx:1.21.0    procmaps "$HTTP_NGINX"  "busybox wget: 200 x GET / and 200 x GET /missing"

echo "=== Unit tests ==="
.venv/bin/pytest -q

echo "=== Demo complete ==="
ls -la "$EX"
