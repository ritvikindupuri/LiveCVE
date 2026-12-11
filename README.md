<p align="center">
  <img src="docs/assets/logo.png" alt="LiveCVE logo" width="140">
</p>

<h1 align="center">LiveCVE</h1>

<p align="center"><b>Find out which CVEs in a container image actually run.</b></p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-informational">
  <img alt="eBPF" src="https://img.shields.io/badge/eBPF-bpftrace-F2B705">
  <img alt="Trivy" src="https://img.shields.io/badge/Trivy-JSON-1904DA?logo=trivy&logoColor=white">
  <img alt="SARIF" src="https://img.shields.io/badge/SARIF-2.1.0-181717?logo=github">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white">
</p>

## Overview

Image scanners such as Trivy and Grype list every CVE in every installed package. A typical old image returns hundreds, and most of that code never runs. Teams cannot tell which ones to fix first.

LiveCVE answers one question: **which of these CVEs belong to code the container actually started or loaded?**

It works in three steps:

- **Inventory.** It runs Trivy on the image to get the CVE list, and reads the image's package databases (dpkg, apk, pip) to learn which files each package owns.
- **Observe.** It starts the image as a fresh container on a Linux host, sends it real traffic, and watches it with eBPF (bpftrace). It records every program started, every file opened, and every file mapped as executable code. If eBPF is not available, it samples `/proc/<pid>/maps` instead and labels the report as a fallback.
- **Rank.** It matches what ran to the package files and tags each CVE:
  - **EXECUTED:** a program from the vulnerable package was started.
  - **LOADED:** a shared library or Python module from the package was loaded into a running process.
  - **DORMANT:** nothing from the package ran while LiveCVE watched.

**Companion project.** LiveCVE pairs with [OriginTrace](https://github.com/ritvikindupuri/OriginTrace_DevSecOps). OriginTrace maps eBPF runtime events to sinks in your own source code to triage SAST findings; LiveCVE maps them to third-party image packages to triage SCA and image scanner findings.

**The honest limit.** LiveCVE works at the file level. LOADED means the library was in memory, not that the vulnerable function inside it was called. DORMANT only covers the runs you have observed, even after those runs are merged. LiveCVE never claims more than that.

**Demo result.** On a deliberately old Python web app, 142 critical or high CVEs dropped to 28 that were executed or loaded. Pillow, PyYAML and cryptography were installed but never imported, so all their CVEs landed in DORMANT. Full results: [docs/DEMO-REPORT.md](docs/DEMO-REPORT.md).

## Key Features

- **Three evidence tags:** EXECUTED, LOADED and DORMANT, plus UNMAPPED when a package's files cannot be listed, so LiveCVE makes no claim either way.
- **Real kernel evidence.** A bpftrace program records `execve`, successful `openat`, and executable memory mappings (`security_mmap_file` with `PROT_EXEC`), and keeps only events from the target container's cgroup.
- **Clearly labeled fallback.** Without eBPF, a sidecar samples `/proc/<pid>/exe` and `/proc/<pid>/maps` once per second, and every report says `FALLBACK`.
- **OS and language packages.** Debian and Ubuntu (dpkg), Alpine (apk), Python (dist-info RECORD), and Go binaries reported by Trivy.
- **Symlink aware.** Resolves merged-usr links such as `/lib` to `/usr/lib`, and library version links such as `libz.so.1`, using the image's own filesystem.
- **Four outputs:** a ranked terminal table, JSON, SARIF 2.1.0 for GitHub code scanning, and a short Markdown report.
- **Scanner choice.** Runs Trivy by default, or reads an existing Trivy or Grype JSON file.
- **CI gate.** `--fail-on EXECUTED` or `--fail-on LOADED` exits with code 2 when a CVE reaches that level.
- **Multi-run merge.** `livecve merge` combines JSON reports, or `--evidence-dir` accumulates evidence per image. The strongest tag wins, so a CVE stays EXECUTED or LOADED once any run observes it. DORMANT is reported as not observed in N runs totaling X seconds, not as unreachable.

## System Architecture

The diagram shows how one image moves through LiveCVE, from inventory to a ranked report.

<p align="center">
  <img src="docs/assets/architecture.png" alt="LiveCVE system architecture" width="100%">
</p>
<p align="center"><b>Figure 1. LiveCVE system architecture: CVEs and package files from the image are joined with eBPF evidence from a live container</b></p>

1. **Inputs.** You name a container image and a workload command that sends it real client traffic.
2. **Inventory.** Trivy lists the CVEs per package. LiveCVE exports the image filesystem and reads the package databases to list the files each package owns.
3. **Observe.** LiveCVE attaches bpftrace, starts a fresh container, and runs the workload. bpftrace reports each program start, file open, and executable mapping. If eBPF is unavailable, the `/proc` maps sampler runs instead.
4. **Map.** The mapper resolves symlinks, matches observed files to package files, and gives each CVE its tag.
5. **Report.** CVEs are ranked by tag, then severity, and written as a table, SARIF, JSON and Markdown.

## Tech Stack

- **Runtime evidence:** eBPF through bpftrace 0.23.2, run in a privileged tracer container built from `debian:trixie-slim`. This is the same deployment model Falco and Tetragon use.
- **Fallback collector:** `busybox` sidecar sharing the target's PID namespace.
- **CVE inventory:** Trivy JSON (default) or Grype JSON.
- **Container runtime:** Docker Engine 28.5.2 with cgroup v2.
- **Host:** Linux with BTF (`/sys/kernel/btf/vmlinux`). Tested on Kali Linux 2026.3, kernel 7.1.5.
- **Language and packaging:** Python 3.9 or later, standard library only. pytest for tests.
- **Reporting:** SARIF 2.1.0 for GitHub code scanning, JSON, Markdown.
- **Diagram and logo:** SVG rendered with cairosvg. Docker, Trivy, GitHub and Linux icons from Simple Icons (CC0); bpftrace icon from the ebpf.io project landscape.

## Setup Instructions

Requires Linux with cgroup v2, Docker, Python 3.9+, and Trivy. eBPF mode also needs kernel BTF and permission to run a privileged container.

```bash
git clone https://github.com/ritvikindupuri/LiveCVE.git
cd LiveCVE

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[test]"

# Build the eBPF tracer image (bpftrace in a container)
docker build -t livecve-tracer:local demo/tracer

# Confirm the pieces
livecve --version
trivy --version
docker version
ls /sys/kernel/btf/vmlinux
```

**Install Trivy** if it is missing:

```bash
# Kali
sudo apt-get install -y trivy

# Any Linux (official install script)
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin
```

**Run the unit tests** (no Docker needed):

```bash
pytest -q
```

## Usage Guide

### Command map

| Command | Purpose |
| --- | --- |
| `livecve scan IMAGE --workload CMD` | Inventory, scan, watch a live container, and rank its CVEs |
| `livecve analyze --inventory ... --vulns ... --observation ...` | Rank CVEs offline from saved files |
| `livecve inventory IMAGE` | Show which files each package in an image owns |
| `livecve script` | Print the bpftrace program LiveCVE runs |
| `livecve merge REPORT [REPORT ...]` | Combine evidence from several run reports, or from `--evidence-dir` |

### 1. Scan an image under a workload

The workload is a shell command on the host. Run the client in its own container so its activity is not counted as the target's. `{cid}` becomes the target container id.

```bash
livecve scan nginx:1.21.0 --duration 45 --out out/nginx \
  --workload 'docker run --rm --network container:{cid} busybox:latest \
    sh -c "seq 200 | while read i; do wget -q -O /dev/null http://127.0.0.1/; done"' \
  --label "200 x GET /"
```

What happens:

- Trivy scans the image, and LiveCVE reads its package file lists.
- bpftrace attaches, then a fresh `nginx:1.21.0` container starts.
- After a 5 second warmup, the workload runs. LiveCVE keeps watching until 45 seconds have passed since the container started, so late library loads are caught too.
- The container is removed, and the ranked table prints.

### 2. Read the output

The terminal shows four sections:

- **Target:** the image, the workload, how long LiveCVE watched, and which collector was used.
- **Summary:** unique CVE counts per tag, plus how many critical or high CVEs were executed or loaded.
- **Ranked findings:** EXECUTED first, then LOADED, then DORMANT. Within a tag, critical comes first.
- **Evidence:** for each package that ran, the first file LiveCVE saw it use.

A CVE that affects two packages (for example `libssl1.1` and `openssl`) gets one row per package. The summary counts each CVE once, using its strongest tag.

### 3. Files written with `--out`

| File | Contents |
| --- | --- |
| `report.txt` | The full ranked table, every row |
| `livecve.json` | Summary, notes, and every finding with its evidence files |
| `livecve.sarif` | SARIF 2.1.0. EXECUTED is `error`, LOADED is `warning`, DORMANT is `note` |
| `report.md` | Short Markdown summary with the top 15 rows |
| `scanner.json.gz` | Raw Trivy output |
| `inventory.json.gz` | Package to file map and symlink table |
| `observation.json` | Runtime evidence: programs started, files opened, executable mappings |

### 4. Choose the collector

```bash
livecve scan IMAGE --mode auto       # eBPF if the tracer image and BTF exist, else fallback (default)
livecve scan IMAGE --mode ebpf       # require eBPF
livecve scan IMAGE --mode procmaps   # force the /proc maps fallback
```

The fallback samples once per second. It misses short-lived processes, such as entrypoint helper scripts. In the demo it found 0 EXECUTED CVEs on nginx, where eBPF found 2.

### 5. Use an existing scan

```bash
trivy image --format json -o trivy.json nginx:1.21.0
livecve scan nginx:1.21.0 --vulns trivy.json --workload '...'

grype nginx:1.21.0 -o json > grype.json
livecve scan nginx:1.21.0 --vulns grype.json --workload '...'
```

### 6. Re-rank offline

Every scan saves its inputs, so you can re-render reports without Docker:

```bash
livecve analyze --inventory examples/pyapp/inventory.json.gz \
  --vulns examples/pyapp/scanner.json.gz \
  --observation examples/pyapp/observation.json \
  --label "100 x /health and 100 x /parse" --out out/pyapp
```

### 7. Gate CI and upload SARIF

```bash
livecve scan myapp:latest --workload './smoke-test.sh {cid}' --out out --fail-on EXECUTED
# exit 2 if any CVE is EXECUTED; upload out/livecve.sarif with github/codeql-action/upload-sarif
```

Add `--evidence-dir evidence` if you want the gate to use evidence from earlier runs as well. See the next section.

### 8. Merge evidence across runs

A short watch window can miss a monthly job or a rare error handler. `livecve merge` combines several run reports for the same image. The strongest tag wins (EXECUTED, then LOADED, then DORMANT). `--fail-on` applies to the merged result, so a CI gate can use every run you have kept.

```bash
livecve merge examples/nginx/livecve.json examples/nginx-fallback/livecve.json \
  --out examples/nginx-merged --fail-on LOADED
```

To accumulate evidence over time, pass `--evidence-dir`. Each new report is added to `<dir>/index.json`. Later invocations reuse anything already seen:

```bash
livecve scan myapp:latest --workload './smoke-test.sh {cid}' --out out \
  --evidence-dir evidence --fail-on LOADED
```

`scan` and `analyze` accept the same flag. The printed report and the exit code use the merged tags. The current run is also saved as `out/run.json`.

Reports for different image names or digests are refused unless you pass `--allow-mismatch`.

On the two real nginx demo reports (eBPF and the `/proc` maps fallback), merge kept the 2 EXECUTED CVEs that only the eBPF run saw, and labeled 203 CVEs as not observed in 2 runs / 90 seconds. Output: [examples/nginx-merged](examples/nginx-merged).

### 9. Other options

```bash
livecve scan IMAGE --run-args "-e MODE=prod -p 8080:80"   # extra docker create flags
livecve scan IMAGE --cmd "python app.py --debug"          # override the image command
livecve scan IMAGE --warmup 10                            # wait longer before the workload
livecve scan IMAGE --top 50 --no-color                    # longer table, plain text
livecve inventory nginx:1.21.0 -o inv.json.gz             # inventory only
livecve script                                            # show the bpftrace program
```

Workload placeholders: `{cid}` (container id), `{name}` (container name), `{ip}` (bridge IP).

### 10. Demo results

Three old images, each watched for 45 seconds under real traffic on Kali Linux (unique CVEs):

| Image | CVEs | EXECUTED | LOADED | DORMANT |
| --- | ---: | ---: | ---: | ---: |
| `nginx:1.21.0` | 252 | 2 | 47 | 203 |
| `redis:6.2.0` | 262 | 150 | 45 | 67 |
| `livecve-demo-pyapp:old` | 415 | 0 | 138 | 277 |

<p align="center"><img src="docs/assets/screenshots/nginx.png" alt="LiveCVE output for nginx:1.21.0" width="90%"></p>
<p align="center"><b>Figure 2. LiveCVE on nginx:1.21.0 under HTTP load, captured from the Kali VM screen. The [workload] lines show 200 responses for / and 404 responses for /missing.</b></p>

The redis EXECUTED count is almost all from `gosu`, a Go helper that runs for a moment at startup. The demo report explains this and every other result: [docs/DEMO-REPORT.md](docs/DEMO-REPORT.md).

### 11. One-shot demo script

Builds the tracer and demo images, then runs all four demo scans and the unit tests:

```bash
./demo/run-demo.sh
```

To run only some scans, name them: `./demo/run-demo.sh nginx redis`. `./demo/run-demo.sh nginx-merged` rebuilds the merged nginx report from the saved JSON. Set `DEMO_COLOR=1` to keep terminal colors while still saving a plain log.

Results land in `examples/`. Each run log has `[workload]` lines with the HTTP status counts or redis-benchmark rates, which prove the traffic reached the container. The HTTP clients run [demo/workloads/http-loop.sh](demo/workloads/http-loop.sh). Screen captures from the Kali VM are in `docs/assets/screenshots/`.

### Known limits

- **File level, not function level.** LOADED means the library was mapped into memory. It does not show the vulnerable function was called.
- **Watch window only.** DORMANT means unused during the runs you observed. Merge keeps evidence from every run you add, but a code path that never ran in any of those windows, such as a rare `dlopen`, can still load later.
- **Packages without metadata.** Software built from source with no package record (for example the Python interpreter in the official `python` images) is invisible to Trivy and to LiveCVE.
- **Whole-binary evidence for Go.** A Go binary that runs is EXECUTED for every CVE in its embedded standard library, even if the vulnerable Go package was never used.
- **Privilege.** eBPF mode runs bpftrace in a privileged container. Use it only on hosts you own.

## Technical Documentation Link

Design, the bpftrace program, matching rules, and limits in depth: [docs/LiveCVE_Technical_Documentation.pdf](docs/LiveCVE_Technical_Documentation.pdf).

Demo method and results: [docs/DEMO-REPORT.md](docs/DEMO-REPORT.md).

## License

MIT. See [LICENSE](LICENSE).
