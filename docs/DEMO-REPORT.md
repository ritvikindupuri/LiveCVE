# LiveCVE Demo Report

**Date:** November 26, 2026 (scans); November 27, 2026 (nginx report merge)
**Host:** Kali Linux 2026.3 VM, kernel 7.1.5, Docker 28.5.2, cgroup v2
**Tools:** LiveCVE 0.1.0, Trivy (Kali package), bpftrace 0.23.2

## 1. What was tested

**The question:** of all the CVEs a scanner reports for an image, how many belong to code the container actually ran?

**Why it matters:** scanners report every CVE in every installed package. Teams then spend time on packages that never execute.

**Companion project:** this is the SCA side of [OriginTrace](https://github.com/ritvikindupuri/OriginTrace_DevSecOps). OriginTrace uses runtime events to triage SAST findings in first-party code. LiveCVE uses them to triage scanner findings in third-party image packages.

**What we did:** we ran three deliberately old images under real client traffic, traced them with eBPF, and tagged every CVE by what ran. We then repeated one image with the `/proc` maps fallback to compare the two collectors.

## 2. Inputs and commands

**Images under test**

| Run | Image | Image ID | Base OS | Why it was chosen |
| --- | --- | --- | --- | --- |
| nginx | `nginx:1.21.0` | `4f380adfc10f` | Debian 10.10 (end of life) | Old web server, 2021 |
| redis | `redis:6.2.0` | `cc69ae189a1a` | Debian 10.8 (end of life) | Old database; ships a Go helper binary (`gosu`) |
| pyapp | `livecve-demo-pyapp:old` | `d37e47cbefcf` | Debian 11.11 (end of life) | Small Flask API with pinned 2021 libraries |

**The demo Python app** ([demo/pyapp](../demo/pyapp)) is built from `python:3.9-slim-bullseye` with these pinned packages:

- **Imported by the app:** flask 2.0.1, werkzeug 2.0.1, jinja2 3.0.1, requests 2.25.1, urllib3 1.26.4.
- **Installed but never imported:** pyyaml 5.3.1, pillow 8.1.0, cryptography 3.3.2.

The app has two endpoints. `/health` returns a JSON status. `/parse` uses `requests` to build a URL (no network call) and returns parsed JSON.

**Workloads.** Each client runs in its own container that shares the target's network, so the client's own activity is never counted as the target's.

| Run | Workload (exact client command) | Traffic | Proof it reached the target (from the run log) |
| --- | --- | --- | --- |
| nginx | `sh /w/http-loop.sh 200 http://127.0.0.1 / /missing` in `busybox` | 200 x `GET /` and 200 x `GET /missing` | 200 x HTTP 200 and 200 x HTTP 404 |
| redis | `redis-benchmark -q -n 5000 -t set,get,incr,lpush,lpop` in `redis:6.2.0` | 5000 requests each of SET, GET, INCR, LPUSH, LPOP | 8,803 to 10,373 requests per second for each command |
| pyapp | `sh /w/http-loop.sh 100 http://127.0.0.1:8000 /health /parse` in `busybox` | 100 x `GET /health` and 100 x `GET /parse` | 100 x HTTP 200 on each path |

The HTTP client is [demo/workloads/http-loop.sh](../demo/workloads/http-loop.sh), mounted read-only at `/w`. It counts the status code of every request, so the log shows whether the traffic really arrived. The fallback run used the same nginx workload and got the same 200 and 404 counts.

**Scan command** (from [demo/run-demo.sh](../demo/run-demo.sh); same for every run):

```bash
livecve scan IMAGE --mode ebpf --duration 45 --top 15 --no-color \
  --workload "$WORKLOAD" --label "$LABEL" --out examples/RUN
```

- `--duration 45`: watch each container for 45 seconds from start.
- `--mode ebpf`: use bpftrace. The fourth run used `--mode procmaps` on nginx with the same workload.
- Every run used a fresh container that was removed afterward.

## 3. Method

Each run followed the same five steps:

1. **Scan.** Trivy scanned the image and listed CVEs per package.
2. **Inventory.** LiveCVE exported the image filesystem and read the package databases (dpkg file lists and Python `RECORD` files) to learn which files each package owns.
3. **Trace.** bpftrace attached before the container started. It recorded three kinds of events from processes inside containers: programs started (`execve`), files opened (`openat`), and files mapped as executable code (`security_mmap_file` with `PROT_EXEC`). Only events from the target container's cgroup were kept.
4. **Drive.** After a 5 second warmup, the workload ran. Tracing continued until 45 seconds had passed.
5. **Match.** LiveCVE resolved symlinks using the image's own filesystem, matched observed files to package files, and tagged each CVE.

**How each tag is decided**

| Tag | Rule | Example evidence from this demo |
| --- | --- | --- |
| **EXECUTED** | A program file owned by the package was started | `/usr/bin/dpkg-query` (package `dpkg`) |
| **LOADED** | A shared library from the package was opened and mapped as executable, or a Python module (`.py`, `.pyc`, `.so`) from the package was opened by the interpreter | `/usr/lib/x86_64-linux-gnu/libcrypto.so.1.1` (package `libssl1.1`) |
| **DORMANT** | No file from the package was started or loaded during the 45 seconds | every Pillow file |
| **UNMAPPED** | The package's file list could not be found, so no claim is made | none in this demo |

**How counts work:** one CVE can affect several packages. The summary counts each unique CVE once, using its strongest tag.

## 4. Results

Every figure below is a real screen capture of the Kali VM desktop, taken while the run was on screen. The raw text of each run is in [examples/](../examples).

**Summary across all runs** (unique CVEs)

| Run | Collector | CVEs | EXECUTED | LOADED | DORMANT | Critical or high: total / executed or loaded |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| nginx | eBPF | 252 | 2 | 47 | 203 | 105 / 24 |
| redis | eBPF | 262 | 150 | 45 | 67 | 126 / 94 |
| pyapp | eBPF | 415 | 0 | 138 | 277 | 142 / 28 |
| nginx | /proc fallback | 252 | 0 | 47 | 205 | 105 / 23 |

### nginx:1.21.0

<p align="center"><img src="assets/screenshots/nginx.png" alt="nginx results" width="90%"></p>
<p align="center"><b>Figure 2. nginx:1.21.0 under HTTP load, traced with eBPF (the [workload] lines at the top show the responses)</b></p>

- **6 of the 76 packages with CVEs ran.** 2 were executed and 4 were loaded.
- **EXECUTED:** `dpkg` and `coreutils`. The official entrypoint scripts call `dpkg-query`, `touch` and other tools at startup. So `CVE-2022-1664` (critical, dpkg) sits at the top of the list.
- **LOADED:** `libc6`, `libssl1.1`, `zlib1g` and `libpcre3`, all mapped into the nginx process.
- **DORMANT:** 203 CVEs, including 81 critical or high. The largest critical or high groups were in `libexpat1`, `libc-bin`, `openssl`, `curl` and `libxml2`.

### redis:6.2.0

<p align="center"><img src="assets/screenshots/redis.png" alt="redis results" width="90%"></p>
<p align="center"><b>Figure 3. redis:6.2.0 under redis-benchmark, traced with eBPF</b></p>

- **5 of the 55 packages with CVEs ran.** 2 were executed and 3 were loaded.
- **EXECUTED:** 149 of the 150 come from `gosu`, a Go binary that the entrypoint starts to drop root before launching Redis. Trivy reports CVEs in its embedded Go 1.13.10 standard library. The last one is in `coreutils`, because the entrypoint runs `id`.
- **LOADED:** `libc6`, `libssl1.1` and `libpcre3`, mapped into `redis-server`.
- **Read with care:** `gosu` runs for a fraction of a second, and uses little of the Go standard library. EXECUTED is accurate at the file level, but it overstates real exposure here. See Limits.

### livecve-demo-pyapp:old

<p align="center"><img src="assets/screenshots/pyapp.png" alt="pyapp results" width="90%"></p>
<p align="center"><b>Figure 4. Demo Flask app under HTTP load, traced with eBPF</b></p>

- **12 of the 75 packages with CVEs were loaded.** None were executed as programs, because the Python interpreter in this image is built from source and has no package record.
- **LOADED Python packages:** Flask, Werkzeug, Jinja2, requests, urllib3 and idna, each seen through its `.pyc` files.
- **DORMANT Python packages:** exactly the three the app never imports, plus pip tooling.

<p align="center"><img src="assets/screenshots/pyapp-dormant.png" alt="dormant python packages" width="80%"></p>
<p align="center"><b>Figure 5. CVE counts per Python package, counted from examples/pyapp/report.txt in the same terminal</b></p>

| Package | Tag | CVEs | Critical | High |
| --- | --- | ---: | ---: | ---: |
| Pillow 8.1.0 | DORMANT | 69 | 8 | 44 |
| cryptography 3.3.2 | DORMANT | 11 | 0 | 4 |
| PyYAML 5.3.1 | DORMANT | 1 | 1 | 0 |
| urllib3 1.26.4 | LOADED | 11 | 0 | 8 |
| Werkzeug 2.0.1 | LOADED | 10 | 0 | 2 |
| Flask 2.0.1 | LOADED | 2 | 0 | 1 |

### Fallback comparison: nginx with /proc maps sampling

<p align="center"><img src="assets/screenshots/nginx-fallback.png" alt="nginx fallback results" width="90%"></p>
<p align="center"><b>Figure 6. The same nginx run with the /proc maps fallback, clearly labeled FALLBACK</b></p>

- **Same LOADED result:** 47 CVEs in the same 4 libraries, because nginx keeps them mapped the whole time.
- **Missed both EXECUTED packages:** the entrypoint's `dpkg-query` and `touch` finished before the first sample. The only program seen was `/usr/sbin/nginx`, which has no package CVEs in this scan.
- **Net effect:** `CVE-2022-1664` (critical) dropped from EXECUTED to DORMANT. This is why eBPF is the default.

## 5. Multi-run merge

Each scan still covers one watch window, so a monthly job or a rare error handler can be marked DORMANT if it did not run. `livecve merge` combines reports for the same image and keeps the strongest tag any run assigned.

This section uses the two real nginx reports already in this demo: the eBPF run and the `/proc` maps fallback. They are the same image and the same HTTP workload, with different collectors. That is not a test of two different jobs. It is a fair test of the merge rule: keep whatever any run observed.

```bash
livecve merge examples/nginx/livecve.json examples/nginx-fallback/livecve.json \
  --out examples/nginx-merged
```

| Source | Collector | Watched | EXECUTED | LOADED | DORMANT |
| --- | --- | --- | ---: | ---: | ---: |
| eBPF only | eBPF | 45s | 2 | 47 | 203 |
| fallback only | `/proc` maps | 45s | 0 | 47 | 205 |
| merged | both | 90s total | 2 | 47 | 203 |

- The 2 EXECUTED CVEs (`CVE-2022-1664` in `dpkg`, and `CVE-2016-2781` in `coreutils`) were seen in 1 of 2 runs, the eBPF run, and stayed EXECUTED.
- The 47 LOADED CVEs were seen in both runs.
- The 203 DORMANT CVEs are labeled "not observed in 2 runs / 90 seconds."
- Critical or high stays 105 total, 24 executed or loaded, the same as the eBPF run alone.

The fallback run alone would have dropped the critical dpkg CVE to DORMANT. After the merge it stays EXECUTED, which is the point of keeping evidence across runs. This demo does not itself exercise a monthly job or a rare error handler. Those would need their own runs added to the same store.

Raw output: [examples/nginx-merged](../examples/nginx-merged).

## 6. Takeaways

- **Most scanner findings never ran.** Across the three eBPF runs, 547 of 929 CVEs (59%) were DORMANT.
- **Critical and high noise drops sharply when the app is narrow.** The Python app went from 142 critical or high CVEs to 28 executed or loaded. nginx went from 105 to 24.
- **Unused dependencies are a cheap fix.** Removing Pillow, cryptography and PyYAML from the Python app would remove 81 CVEs with no code change.
- **Startup scripts count.** nginx's top finding came from a helper that runs only at startup. A scanner cannot show that; a runtime trace can.
- **EXECUTED needs context for Go binaries.** The redis image shows how one short-lived helper can dominate the list.
- **eBPF beats sampling for short-lived processes.** The fallback agreed on libraries but missed both startup executions.
- **Merge keeps evidence that a later run misses.** Combining the nginx eBPF and fallback reports left the 2 EXECUTED CVEs in place, even though the fallback run did not see them.

## 7. Limits

- **File level, not function level.** LOADED means the library was in memory. It does not mean the vulnerable function was called. `libc6` is LOADED in every run because almost every program uses it.
- **Watch window only.** DORMANT means unused during these runs and these workloads. Other requests, cron jobs or rare error paths could still load more code. Merge records what any of the kept runs observed. It does not prove the remaining DORMANT CVEs are unreachable.
- **Whole-binary Go evidence.** All 149 `gosu` CVEs are tagged EXECUTED because the binary ran, not because the vulnerable Go packages were used.
- **No package record, no claim.** The Python interpreter and `redis-server` are built from source and have no package record, so neither Trivy nor LiveCVE lists CVEs for them. The `nginx` package comes from nginx.org, and Trivy reported no CVEs for it.
- **Scanner accuracy carries through.** LiveCVE re-ranks Trivy's list; it does not verify that each CVE applies.
- **Lab host.** Results come from one Kali VM. The tracer ran as a privileged container.

## 8. Conclusion

LiveCVE turned three long scanner reports into short, evidence-backed fix lists. On every image, most CVEs were DORMANT, and the ones that were EXECUTED or LOADED came with the exact file that proved it. The Python app shows the clearest win: the packages it never imports carried 81 CVEs, and LiveCVE separated them without reading any source code. Merging the two nginx reports kept the 2 EXECUTED CVEs that only eBPF saw, and labeled the rest as not observed in 2 runs / 90 seconds. The limits are stated plainly: this is library-level evidence, and DORMANT still means not observed, not safe to ignore. It tells you what to fix first, not what is safe to ignore forever.

**Reproduce:** `./demo/run-demo.sh` on a Linux host with Docker, Trivy and kernel BTF. Raw outputs for every run, and the merged nginx report, are in [examples/](../examples).
