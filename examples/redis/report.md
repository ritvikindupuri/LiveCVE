# LiveCVE report: `redis:6.2.0`

- **Workload:** redis-benchmark: 5000 x SET, GET, INCR, LPUSH, LPOP
- **Watched for:** 45 seconds
- **Collector:** eBPF (bpftrace: execve, openat, executable mmap)
- **CVEs:** 262 unique, across 341 package findings
- **Critical or high:** 126 total, 94 executed or loaded

| Tag | CVEs | Meaning |
|---|---:|---|
| EXECUTED | 150 | a program from the vulnerable package was started |
| LOADED | 45 | code from the vulnerable package was loaded into a running process |
| DORMANT | 67 | installed, but nothing from the package ran while LiveCVE watched |

## Fix first (top 15)

| Tag | Severity | CVE | Package | Installed | Fixed |
|---|---|---|---|---|---|
| EXECUTED | CRITICAL | CVE-2022-23806 | stdlib | v1.13.10 | 1.16.14, 1.17.7 |
| EXECUTED | CRITICAL | CVE-2023-24538 | stdlib | v1.13.10 | 1.19.8, 1.20.3 |
| EXECUTED | CRITICAL | CVE-2023-24540 | stdlib | v1.13.10 | 1.19.9, 1.20.4 |
| EXECUTED | CRITICAL | CVE-2024-24790 | stdlib | v1.13.10 | 1.21.11, 1.22.4 |
| EXECUTED | CRITICAL | CVE-2025-68121 | stdlib | v1.13.10 | 1.24.13, 1.25.7, 1.26.0-rc.3 |
| EXECUTED | HIGH | CVE-2020-16845 | stdlib | v1.13.10 | 1.13.15, 1.14.7 |
| EXECUTED | HIGH | CVE-2021-27918 | stdlib | v1.13.10 | 1.15.9, 1.16.1 |
| EXECUTED | HIGH | CVE-2021-33195 | stdlib | v1.13.10 | 1.15.13, 1.16.5 |
| EXECUTED | HIGH | CVE-2021-33196 | stdlib | v1.13.10 | 1.15.13, 1.16.5 |
| EXECUTED | HIGH | CVE-2021-33198 | stdlib | v1.13.10 | 1.15.13, 1.16.5 |
| EXECUTED | HIGH | CVE-2021-39293 | stdlib | v1.13.10 | 1.16.8, 1.17.1 |
| EXECUTED | HIGH | CVE-2021-41771 | stdlib | v1.13.10 | 1.16.10, 1.17.3 |
| EXECUTED | HIGH | CVE-2021-41772 | stdlib | v1.13.10 | 1.16.10, 1.17.3 |
| EXECUTED | HIGH | CVE-2021-44716 | stdlib | v1.13.10 | 1.16.12, 1.17.5 |
| EXECUTED | HIGH | CVE-2022-23772 | stdlib | v1.13.10 | 1.16.14, 1.17.7 |

## Limits

Library-level evidence only: LOADED means the library was in memory, not that the vulnerable function was called. DORMANT covers only the observed workload window.
