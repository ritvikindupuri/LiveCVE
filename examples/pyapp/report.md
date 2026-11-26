# LiveCVE report: `livecve-demo-pyapp:old`

- **Workload:** busybox wget: 100 x GET /health and 100 x GET /parse
- **Watched for:** 45 seconds
- **Collector:** eBPF (bpftrace: execve, openat, executable mmap)
- **CVEs:** 415 unique, across 690 package findings
- **Critical or high:** 142 total, 28 executed or loaded

| Tag | CVEs | Meaning |
|---|---:|---|
| EXECUTED | 0 | a program from the vulnerable package was started |
| LOADED | 138 | code from the vulnerable package was loaded into a running process |
| DORMANT | 277 | installed, but nothing from the package ran while LiveCVE watched |

## Fix first (top 15)

| Tag | Severity | CVE | Package | Installed | Fixed |
|---|---|---|---|---|---|
| LOADED | CRITICAL | CVE-2023-45853 | zlib1g | 1:1.2.11.dfsg-2+deb11u2 | - |
| LOADED | HIGH | CVE-2023-30861 | Flask | 2.0.1 | 2.3.2, 2.2.5 |
| LOADED | HIGH | CVE-2023-25577 | Werkzeug | 2.0.1 | 2.2.3 |
| LOADED | HIGH | CVE-2024-34069 | Werkzeug | 2.0.1 | 3.0.3 |
| LOADED | HIGH | CVE-2025-69421 | libssl1.1 | 1.1.1w-0+deb11u3 | 1.1.1w-0+deb11u5 |
| LOADED | HIGH | CVE-2026-107494 | libssl1.1 | 1.1.1w-0+deb11u3 | - |
| LOADED | HIGH | CVE-2026-124709 | libssl1.1 | 1.1.1w-0+deb11u3 | - |
| LOADED | HIGH | CVE-2026-28387 | libssl1.1 | 1.1.1w-0+deb11u3 | 1.1.1w-0+deb11u7 |
| LOADED | HIGH | CVE-2026-28388 | libssl1.1 | 1.1.1w-0+deb11u3 | 1.1.1w-0+deb11u7 |
| LOADED | HIGH | CVE-2026-28389 | libssl1.1 | 1.1.1w-0+deb11u3 | 1.1.1w-0+deb11u7 |
| LOADED | HIGH | CVE-2026-28390 | libssl1.1 | 1.1.1w-0+deb11u3 | 1.1.1w-0+deb11u7 |
| LOADED | HIGH | CVE-2026-45447 | libssl1.1 | 1.1.1w-0+deb11u3 | 1.1.1w-0+deb11u8 |
| LOADED | HIGH | CVE-2026-84782 | libssl1.1 | 1.1.1w-0+deb11u3 | - |
| LOADED | HIGH | CVE-2026-53613 | libuuid1 | 2.36.1-8+deb11u2 | - |
| LOADED | HIGH | CVE-2026-53615 | libuuid1 | 2.36.1-8+deb11u2 | - |

## Limits

Library-level evidence only: LOADED means the library was in memory, not that the vulnerable function was called. DORMANT covers only the observed workload window.
