"""Text table, JSON, SARIF 2.1.0 and Markdown output."""

from __future__ import annotations

import json
import sys
from typing import Dict, List, Optional

from . import __version__
from .mapper import TAGS, Row, summary

COLORS = {"EXECUTED": "\033[1;91m", "LOADED": "\033[93m", "DORMANT": "\033[92m",
          "UNMAPPED": "\033[37m", "bold": "\033[1m", "reset": "\033[0m"}
MEANING = {
    "EXECUTED": "a program from the vulnerable package was started",
    "LOADED": "code from the vulnerable package was loaded into a running process",
    "DORMANT": "installed, but nothing from the package ran while LiveCVE watched",
    "UNMAPPED": "package files could not be listed, so no claim is made",
}
LIMIT = ("Library-level evidence only: LOADED means the library was in memory, not that the "
         "vulnerable function was called. DORMANT covers only the observed workload window.")


def _c(key: str, text: str, color: bool) -> str:
    return f"{COLORS.get(key, '')}{text}{COLORS['reset']}" if color else text


def _mode_label(meta: Dict) -> str:
    if meta.get("mode") == "procmaps":
        return "FALLBACK /proc/<pid>/maps sampling (eBPF unavailable)"
    return "eBPF (bpftrace: execve, openat, executable mmap)"


def render_text(rows: List[Row], meta: Dict, color: Optional[bool] = None, top: int = 25) -> str:
    if color is None:
        color = sys.stdout.isatty()
    s = summary(rows)
    out: List[str] = []
    w = out.append
    w(_c("bold", f"LiveCVE {__version__}  runtime CVE ranking", color))
    w("")
    w(_c("bold", "Target", color))
    w(f"  image:      {meta.get('image', '?')}")
    if meta.get("workload"):
        w(f"  workload:   {meta['workload']}")
    if meta.get("duration"):
        w(f"  watched:    {meta['duration']}s")
    w(f"  collector:  {_mode_label(meta)}")
    w("")
    w(_c("bold", "Summary", color))
    w(f"  {s['unique_cves']} unique CVEs in {s['findings']} package findings")
    for t in TAGS:
        n = s["cves_by_tag"][t]
        if t == "UNMAPPED" and n == 0:
            continue
        w(f"  {_c(t, t.ljust(9), color)} {str(n).rjust(4)}   {MEANING[t]}")
    sev = s["cves_by_tag_and_severity"]
    ch_all = sum(sev[t][x] for t in TAGS for x in ("CRITICAL", "HIGH"))
    ch_live = sum(sev[t][x] for t in ("EXECUTED", "LOADED") for x in ("CRITICAL", "HIGH"))
    w(f"  Critical or high: {ch_all} total, {ch_live} executed or loaded")
    w("")
    w(_c("bold", f"Ranked findings (top {min(top, len(rows))} of {len(rows)})", color))
    w(f"  {'TAG':<9} {'SEVERITY':<9} {'CVE':<20} {'PACKAGE':<24} {'INSTALLED':<22} FIXED")
    for r in rows[:top]:
        w(f"  {_c(r.tag, r.tag.ljust(9), color)} {r.severity:<9} {r.cve:<20} "
          f"{r.pkg[:24]:<24} {r.version[:22]:<22} {r.fixed or '-'}")
    ev_rows = [r for r in rows if r.tag in ("EXECUTED", "LOADED")]
    if ev_rows:
        w("")
        w(_c("bold", "Evidence (first file seen per package)", color))
        seen = set()
        for r in ev_rows:
            if r.pkg in seen:
                continue
            seen.add(r.pkg)
            w(f"  {_c(r.tag, r.tag.ljust(9), color)} {r.pkg:<24} {r.evidence[0] if r.evidence else ''}")
    w("")
    w(_c("bold", "Limits", color))
    w("  " + LIMIT)
    return "\n".join(out) + "\n"


def render_json(rows: List[Row], meta: Dict) -> str:
    doc = {"tool": "LiveCVE", "version": __version__, **meta, "summary": summary(rows),
           "limits": LIMIT, "findings": [r.to_dict() for r in rows]}
    return json.dumps(doc, indent=2)


SARIF_LEVEL = {"EXECUTED": "error", "LOADED": "warning", "DORMANT": "note", "UNMAPPED": "note"}


def render_sarif(rows: List[Row], meta: Dict) -> str:
    rules, results, seen = [], [], set()
    for r in rows:
        if r.cve not in seen:
            seen.add(r.cve)
            rules.append({
                "id": r.cve,
                "shortDescription": {"text": r.title or r.cve},
                "helpUri": r.url or f"https://avd.aquasec.com/nvd/{r.cve.lower()}",
                "properties": {"severity": r.severity},
            })
        msg = (f"{r.tag}: {r.cve} in {r.pkg} {r.version} ({r.severity}). {MEANING[r.tag]}."
               + (f" Fixed in {r.fixed}." if r.fixed else ""))
        results.append({
            "ruleId": r.cve,
            "level": SARIF_LEVEL[r.tag],
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": (r.evidence[0].split(" ")[0].lstrip("/") if r.evidence else
                        f"image/{meta.get('image', 'unknown')}/{r.pkg}")}}}],
            "properties": {"livecve.tag": r.tag, "package": r.pkg, "installed": r.version,
                           "fixed": r.fixed, "evidence": r.evidence},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "LiveCVE", "version": __version__,
                                "informationUri": "https://github.com/ritvikindupuri/LiveCVE",
                                "rules": rules}},
            "properties": {"image": meta.get("image"), "collector": meta.get("mode")},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


def render_markdown(rows: List[Row], meta: Dict, top: int = 15) -> str:
    s = summary(rows)
    o: List[str] = []
    w = o.append
    w(f"# LiveCVE report: `{meta.get('image', '?')}`")
    w("")
    w(f"- **Workload:** {meta.get('workload') or 'none (idle container)'}")
    w(f"- **Watched for:** {meta.get('duration', '?')} seconds")
    w(f"- **Collector:** {_mode_label(meta)}")
    w(f"- **CVEs:** {s['unique_cves']} unique, across {s['findings']} package findings")
    sev = s["cves_by_tag_and_severity"]
    ch_all = sum(sev[t][x] for t in TAGS for x in ("CRITICAL", "HIGH"))
    ch_live = sum(sev[t][x] for t in ("EXECUTED", "LOADED") for x in ("CRITICAL", "HIGH"))
    w(f"- **Critical or high:** {ch_all} total, {ch_live} executed or loaded")
    w("")
    w("| Tag | CVEs | Meaning |")
    w("|---|---:|---|")
    for t in TAGS:
        if t == "UNMAPPED" and s["cves_by_tag"][t] == 0:
            continue
        w(f"| {t} | {s['cves_by_tag'][t]} | {MEANING[t]} |")
    w("")
    w(f"## Fix first (top {min(top, len(rows))})")
    w("")
    w("| Tag | Severity | CVE | Package | Installed | Fixed |")
    w("|---|---|---|---|---|---|")
    for r in rows[:top]:
        w(f"| {r.tag} | {r.severity} | {r.cve} | {r.pkg} | {r.version} | {r.fixed or '-'} |")
    w("")
    w("## Limits")
    w("")
    w(LIMIT)
    w("")
    return "\n".join(o)
