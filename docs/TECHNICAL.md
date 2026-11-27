# LiveCVE Technical Documentation

This document explains how LiveCVE collects evidence, how it decides each tag, and where its claims stop.

## 1. Problem and scope

- **Input:** a container image and a workload that exercises it.
- **Output:** the image's CVE list, re-ranked by runtime evidence.
- **Question answered:** did any file owned by a vulnerable package run, as a program or as loaded code, while the container served real traffic?
- **Question not answered:** was the vulnerable function inside that file called? LiveCVE works at the file level only.

## 2. Components

| Module | Job |
| --- | --- |
| `livecve/vulns.py` | Runs Trivy, or parses Trivy or Grype JSON, into one flat CVE list |
| `livecve/inventory.py` | Streams `docker export` and builds the package to file map and the symlink table |
| `livecve/paths.py` | Normalizes container paths and resolves symlinks, including directory links |
| `livecve/trace.py` | The bpftrace program, the `/proc` maps sampler, and their parsers |
| `livecve/runtime.py` | Starts the tracer, the target and the workload, and enforces the watch window |
| `livecve/mapper.py` | Joins CVEs, files and evidence, and assigns tags |
| `livecve/report.py` | Text, JSON, SARIF 2.1.0 and Markdown output |
| `livecve/merge.py` | Combines tags and evidence from several run reports or an evidence store |
| `livecve/cli.py` | `scan`, `analyze`, `inventory`, `script`, `merge` |

## 3. Inventory

**CVE list.** `trivy image --format json --scanners vuln`. Each finding becomes a record with the CVE id, package name, installed and fixed versions, severity, and a kind:

- `os` for distro packages (dpkg, apk, rpm results).
- `python` for pip packages. Trivy's `PkgPath` points at the package's `.dist-info/METADATA`.
- `binary` for Go and Rust binaries. The path is the binary itself, for example `usr/local/bin/gosu`.

Grype JSON maps the same way: `deb`, `apk` and `rpm` become `os`; `python` stays `python`; `go-module` and `binary` become `binary`.

**File ownership.** LiveCVE creates a stopped container from the image and streams `docker export` through Python's `tarfile`. It never writes the full filesystem to disk. It keeps:

- Every regular file path, symlink and hard link.
- The contents of package databases only:
  - dpkg: `/var/lib/dpkg/info/<pkg>.list` (architecture suffixes such as `:amd64` are stripped).
  - apk: `/lib/apk/db/installed` (`P:` package, `F:` folder, `R:` file).
  - Python: every `*.dist-info/RECORD`, with the package name from `METADATA`.

Directory entries in dpkg lists are dropped. A listed path is kept if it is a file or link, including when it is reached through a directory symlink.

## 4. Runtime evidence

### 4.1 eBPF collector

LiveCVE runs bpftrace in a privileged container (`--privileged --pid=host`, with tracefs and debugfs mounted). This is the same deployment model as Falco and Tetragon. Print the exact program with `livecve script`.

| Probe | What it records |
| --- | --- |
| `tracepoint:syscalls:sys_enter_execve` | Copies the requested path while the old process image still exists |
| `tracepoint:sched:sched_process_exec` | Emits `EXEC` with that path and the new image's real file name (`mm->exe_file`) |
| `tracepoint:syscalls:sys_enter_openat` and `sys_exit_openat` | Emits `OPEN` for each open that succeeded |
| `kprobe:security_mmap_file` with `PROT_EXEC` | Emits `MMAPX` with the file name of each executable mapping |

**Noise control in the kernel.** Every probe only fires for tasks whose PID namespace level is above 0, which means processes inside containers. Host processes and the tracer itself (it uses the host PID namespace) are skipped.

**Target selection in user space.** Every event carries `cgroup`, the cgroup v2 id. After the target starts, LiveCVE reads `/proc/<pid>/cgroup` and takes the inode number of that cgroup directory, which is the same id. Only matching events are kept. Workload clients run in their own containers, so they have a different cgroup and are dropped.

**Ordering.** The tracer attaches before the container starts, so the entrypoint and its helper scripts are captured.

**String length.** `max_strlen = 256`, so long Python paths are not truncated.

### 4.2 Fallback collector

Used with `--mode procmaps`, or with `--mode auto` when the tracer image or kernel BTF is missing.

- A `busybox` sidecar joins the target's PID namespace (`--pid=container:<id>`, `CAP_SYS_PTRACE`).
- Once per second it reads `/proc/<pid>/exe` and the executable lines of `/proc/<pid>/maps` for every process.
- It skips its own processes by comparing mount namespaces.
- Every report and the JSON `mode` field say `procmaps`, and the text header says `FALLBACK`.

**What it misses:** processes that start and exit between samples, and libraries unloaded between samples. In the demo it missed nginx's startup helpers.

### 4.3 Watch window

- `--duration` counts from container start.
- `--warmup` (default 5 seconds) passes before the workload starts.
- The workload is killed if it runs past the window.
- After the workload, LiveCVE keeps watching until the window ends, so late library loads are still seen.
- The actual watched time is stored in `observation.json` and printed in the report.

## 5. Matching and tags

**Symlink resolution.** Observed paths and package paths are both resolved through the image's own symlink table, component by component. This handles:

- Merged-usr layouts: `/lib/x86_64-linux-gnu/libz.so.1` becomes `/usr/lib/...` when `/lib` links to `usr/lib`.
- Version links: `libz.so.1` becomes `libz.so.1.2.11`.
- Relative and absolute targets, with a 40 hop limit for loops.

Relative paths in `openat` (opened against a directory handle) cannot be resolved and are ignored.

**Tag rules, checked in this order for each package**

1. **EXECUTED** if any package file, after resolution, equals a path passed to `execve`. Also EXECUTED if a package file in a `bin` or `sbin` directory has the same name as a new process image. This catches script interpreters: running `/docker-entrypoint.sh` starts `dash`, and the kernel loads `dash` without an `execve` of its path.
2. **LOADED** if:
   - a shared object (`*.so`, `*.so.N`, including Python extension modules) from the package was opened, and a file with the same resolved name was mapped executable (`MMAPX`). If a run has no `MMAPX` events at all, an open alone counts, and `notes` in `livecve.json` says so; or
   - a Python source or bytecode file (`.py`, `.pyc`) listed in the package's `RECORD` was opened by the interpreter; or
   - in fallback mode, a package file appears in a sampled executable mapping.
3. **DORMANT** if the package has a file list and none of the above happened.
4. **UNMAPPED** if no file list could be found. LiveCVE makes no claim.

**Why both open and mmap for libraries.** `openat` gives the full path but includes plain reads, such as reading a library's bytes. `security_mmap_file` proves executable mapping but only gives the file name. Requiring both gives a full path and proof that code was mapped.

**Ranking.** EXECUTED, then LOADED, then DORMANT, then UNMAPPED. Within a tag: critical, high, medium, low, unknown, then package name and CVE id.

**Counting.** Findings are one row per CVE and package pair. The summary counts unique CVE ids, each under its strongest tag.

## 6. Outputs

| Output | Notes |
| --- | --- |
| Terminal | Target, Summary, ranked table (`--top`), Evidence, Limits |
| `livecve.json` | `summary`, `notes`, `limits`, and `findings[]` with `tag` and up to 5 `evidence` paths |
| `livecve.sarif` | One rule per CVE. Level: EXECUTED `error`, LOADED `warning`, DORMANT and UNMAPPED `note`. The location is the first evidence file, or `image/<image>/<package>` |
| `report.md` | Summary table and the top 15 rows |
| `observation.json` | Collector mode, cgroup id, watched seconds, programs, opens, executable mappings |

`--fail-on EXECUTED` exits 2 if any CVE is EXECUTED. `--fail-on LOADED` exits 2 if any is EXECUTED or LOADED. The same flag on `livecve merge` (and on `scan` or `analyze` with `--evidence-dir`) uses the merged tags.

## 7. Multi-run merge

`livecve merge` reads two or more `livecve.json` reports, or a store created with `--evidence-dir`.

**Tag rule.** For each (CVE, package, version, kind) the strongest tag across the reports wins: EXECUTED, then LOADED, then DORMANT, then UNMAPPED. Evidence paths are unioned, up to 5. `runs_seen` counts how many runs tagged the finding EXECUTED or LOADED. `last_seen` is the latest `started_at` among those runs, when the reports include a timestamp. New `scan` reports write `started_at` in UTC.

**Image check.** Reports must share the same image name. If more than one report includes a digest, the digests must match too. `--allow-mismatch` overrides both checks and records a warning in `notes`.

**Store.** `--evidence-dir DIR` writes `DIR/index.json`, keyed by image name. Adding the same report twice (same fingerprint of image, duration, mode, workload, `started_at`, and finding tags) is ignored. `livecve merge --evidence-dir DIR --image IMAGE` reprints the stored merge with no new files. `scan` and `analyze` accept the same flag: they add the current run to the store, write it as `run.json` under `--out`, and apply `--fail-on` to the merged tags.

**Honest wording.** Merged reports state the number of runs and the total watched time. DORMANT is phrased as "not observed in N runs / X seconds," not as unreachable.

The checked-in example at [examples/nginx-merged](../examples/nginx-merged) was produced from the two real nginx demo reports (eBPF and the `/proc` maps fallback). It is the same image and the same workload, with different collectors. Merge kept the 2 EXECUTED CVEs that only eBPF saw.

## 8. Limits

- **File level, not function level.** A loaded library may never run its vulnerable function. LOADED is a priority signal, not proof of exploitability.
- **Watch window.** DORMANT covers only the code paths exercised in the runs you kept. Merge reduces missed paths by combining windows. It does not prove a DORMANT CVE is unreachable.
- **Go and Rust binaries.** The whole binary is one file, so every embedded module CVE shares one tag.
- **Missing metadata.** Files with no package record, such as software built from source, cannot be attributed. Trivy usually cannot see those CVEs either.
- **Scanner accuracy.** LiveCVE inherits Trivy or Grype false positives and false negatives.
- **Name match for interpreters.** The interpreter rule matches by file name within `bin` and `sbin` directories. Two packages shipping the same binary name in those directories would both match.
- **Privilege.** eBPF mode needs a privileged container and kernel BTF. Use it only on hosts you control.
- **Kernel interfaces.** Tested on kernel 7.1.5. `security_mmap_file` is a kprobe on an internal kernel function and could change in future kernels. If it stops attaching, bpftrace fails to start and LiveCVE reports the error; `--mode procmaps` still works.

## 9. Testing

`pytest -q` runs 37 unit tests with no Docker:

- Path normalization, symlink resolution, and loop safety.
- Inventory from a synthetic image tar: dpkg, apk, Python `RECORD`, hard links, gzip round trip.
- Trivy and Grype parsing, including Go binaries without `PkgPath`.
- bpftrace and sampler parsing, including cgroup filtering.
- Tag rules: EXECUTED, interpreter EXECUTED, LOADED through symlinks, opened but not mapped stays DORMANT, UNMAPPED, and fallback mode.
- Ranking, unique CVE counting, all four output formats, and the `--fail-on` exit code.
- Merge: strongest tag wins, evidence union, `runs_seen` and total watched time, image and digest mismatch checks, `--allow-mismatch`, fingerprint dedup, `--evidence-dir` accumulation, and `--fail-on` on the merged result (including `analyze --evidence-dir`).

## 10. Reproducing the demo

```bash
./demo/run-demo.sh              # all four scans, then the unit tests
./demo/run-demo.sh nginx pyapp  # only the named scans
```

The HTTP workloads run [demo/workloads/http-loop.sh](../demo/workloads/http-loop.sh) inside `busybox`, which shares the target's network. Keeping the loop in a script file avoids nested shell quoting. The script prints how many requests got each status code, so every run log shows that the traffic reached the target.

It builds `livecve-tracer:local` and `livecve-demo-pyapp:old`, pulls `nginx:1.21.0`, `redis:6.2.0` and `busybox:latest`, runs four scans, and runs the tests. See [DEMO-REPORT.md](DEMO-REPORT.md) for results.
