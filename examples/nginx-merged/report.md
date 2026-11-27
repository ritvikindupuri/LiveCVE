# LiveCVE report: `nginx:1.21.0`

- **Workload:** busybox wget: 200 x GET / and 200 x GET /missing
- **Runs merged:** 2
- **Watched for:** 90 seconds total
- **Collector:** mixed: eBPF (bpftrace: execve, openat, executable mmap); FALLBACK /proc/<pid>/maps sampling
- **CVEs:** 252 unique, across 394 package findings
- **Critical or high:** 105 total, 24 executed or loaded

| Tag | CVEs | Meaning |
|---|---:|---|
| EXECUTED | 2 | a program from the vulnerable package was started |
| LOADED | 47 | code from the vulnerable package was loaded into a running process |
| DORMANT | 203 | not observed in 2 runs / 90 seconds |

## Fix first (top 15)

| Tag | Severity | CVE | Package | Installed | Fixed |
|---|---|---|---|---|---|
| EXECUTED | CRITICAL | CVE-2022-1664 | dpkg | 1.19.7 | 1.19.8 |
| EXECUTED | LOW | CVE-2016-2781 | coreutils | 8.30-3 | - |
| LOADED | CRITICAL | CVE-2021-33574 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | CRITICAL | CVE-2021-35942 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | CRITICAL | CVE-2022-23218 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | CRITICAL | CVE-2022-23219 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | CRITICAL | CVE-2021-3711 | libssl1.1 | 1.1.1d-0+deb10u6 | 1.1.1d-0+deb10u7 |
| LOADED | CRITICAL | CVE-2022-37434 | zlib1g | 1:1.2.11.dfsg-1 | 1:1.2.11.dfsg-1+deb10u2 |
| LOADED | CRITICAL | CVE-2023-45853 | zlib1g | 1:1.2.11.dfsg-1 | - |
| LOADED | HIGH | CVE-2020-1751 | libc6 | 2.28-10 | - |
| LOADED | HIGH | CVE-2020-1752 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | HIGH | CVE-2020-6096 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | HIGH | CVE-2021-3326 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | HIGH | CVE-2021-3999 | libc6 | 2.28-10 | 2.28-10+deb10u2 |
| LOADED | HIGH | CVE-2024-2961 | libc6 | 2.28-10 | 2.28-10+deb10u3 |

## Limits

Library-level evidence only: LOADED means the library was in memory, not that the vulnerable function was called. DORMANT means not observed in 2 runs totaling 90 seconds, not that the code is unreachable.
