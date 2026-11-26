"""LiveCVE command line interface."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
from typing import Dict, List, Optional

from . import __version__
from .inventory import Inventory
from .mapper import TAGS, Row, map_cves
from .report import render_json, render_markdown, render_sarif, render_text
from .trace import BPFTRACE_SCRIPT, Observation
from . import vulns as vulnmod


def _write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _emit(rows: List[Row], meta: Dict, args) -> None:
    color = None if not args.no_color else False
    print(render_text(rows, meta, color=color, top=args.top), end="")
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        _write(os.path.join(args.out, "report.txt"), render_text(rows, meta, color=False, top=10**6))
        _write(os.path.join(args.out, "livecve.json"), render_json(rows, meta))
        _write(os.path.join(args.out, "livecve.sarif"), render_sarif(rows, meta))
        _write(os.path.join(args.out, "report.md"), render_markdown(rows, meta))
        print(f"\nWrote report.txt, livecve.json, livecve.sarif, report.md to {args.out}")


def _exit_code(rows: List[Row], fail_on: Optional[str]) -> int:
    if not fail_on:
        return 0
    want = TAGS[: TAGS.index(fail_on) + 1]
    return 2 if any(r.tag in want for r in rows) else 0


def cmd_scan(args) -> int:
    from .runtime import observe

    out = args.out or "livecve-out"
    os.makedirs(out, exist_ok=True)
    print(f"[livecve] inventory: exporting {args.image} filesystem")
    inv = Inventory.from_image(args.image)
    inv.save(os.path.join(out, "inventory.json.gz"))
    print(f"[livecve] inventory: {len(inv.packages)} packages with file lists")
    vpath = os.path.join(out, "scanner.json.gz")
    if args.vulns:
        vulns = vulnmod.load(args.vulns)
    else:
        print(f"[livecve] CVEs: running trivy image {args.image}")
        vulns = vulnmod.run_trivy(args.image, vpath)
    print(f"[livecve] CVEs: {len(vulns)} package findings")
    obs = observe(args.image, workload=args.workload or "", duration=args.duration,
                  warmup=args.warmup, mode=args.mode, run_args=shlex.split(args.run_args or ""),
                  command=shlex.split(args.cmd) if args.cmd else None,
                  tracer_image=args.tracer_image)
    obs.save(os.path.join(out, "observation.json"))
    print(f"[livecve] runtime: {obs.raw_events} events kept ({len(obs.execs)} execs, "
          f"{len(obs.opens)} opened paths, {len(obs.mmap_exec) or len(obs.maps)} executable mappings)\n")
    rows = map_cves(vulns, inv, obs)
    meta = {"image": args.image, "workload": args.label or args.workload, "duration": obs.watched or args.duration,
            "mode": obs.mode, "notes": obs.notes}
    args.out = out
    _emit(rows, meta, args)
    return _exit_code(rows, args.fail_on)


def cmd_analyze(args) -> int:
    inv = Inventory.load(args.inventory)
    vulns = vulnmod.load(args.vulns)
    obs = Observation.load(args.observation)
    rows = map_cves(vulns, inv, obs)
    meta = {"image": args.image or inv.image, "workload": args.label, "duration": obs.watched or None,
            "mode": obs.mode, "notes": obs.notes}
    _emit(rows, meta, args)
    return _exit_code(rows, args.fail_on)


def cmd_inventory(args) -> int:
    inv = Inventory.from_image(args.image)
    if args.output:
        inv.save(args.output)
    kinds: Dict[str, int] = {}
    for p in inv.packages.values():
        kinds[p["kind"]] = kinds.get(p["kind"], 0) + 1
    print(f"{args.image}: {len(inv.packages)} packages "
          + ", ".join(f"{k}={v}" for k, v in sorted(kinds.items()))
          + f", {len(inv.files)} files, {len(inv.links)} links")
    return 0


def cmd_script(args) -> int:
    print(BPFTRACE_SCRIPT.strip())
    return 0


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--out", help="directory for report.txt, livecve.json, livecve.sarif, report.md")
    p.add_argument("--top", type=int, default=25, help="rows in the terminal table (default 25)")
    p.add_argument("--fail-on", choices=["EXECUTED", "LOADED"],
                   help="exit 2 if any CVE is tagged at this level or stronger")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--label", help="workload description to print in reports")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="livecve", description="Rank container CVEs by what actually runs.")
    ap.add_argument("--version", action="version", version=f"livecve {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="inventory, scan, watch a live container, and rank its CVEs")
    s.add_argument("image")
    s.add_argument("--workload", help="host shell command that drives traffic; placeholders {cid} {name} {ip}")
    s.add_argument("--duration", type=int, default=60,
                   help="seconds to watch the container, counted from start (default 60)")
    s.add_argument("--warmup", type=int, default=5, help="seconds after start before the workload (default 5)")
    s.add_argument("--mode", choices=["auto", "ebpf", "procmaps"], default="auto",
                   help="collector: eBPF, /proc maps fallback, or auto (default)")
    s.add_argument("--vulns", help="use an existing Trivy or Grype JSON instead of running Trivy")
    s.add_argument("--run-args", help="extra docker create flags, quoted (for example \"-e KEY=v\")")
    s.add_argument("--cmd", help="override the image command")
    s.add_argument("--tracer-image", default="livecve-tracer:local")
    _common(s)
    s.set_defaults(func=cmd_scan)

    a = sub.add_parser("analyze", help="rank CVEs offline from saved inventory, scanner and observation files")
    a.add_argument("--inventory", required=True)
    a.add_argument("--vulns", required=True, help="Trivy or Grype JSON")
    a.add_argument("--observation", required=True)
    a.add_argument("--image")
    _common(a)
    a.set_defaults(func=cmd_analyze)

    i = sub.add_parser("inventory", help="list which files each package in an image owns")
    i.add_argument("image")
    i.add_argument("-o", "--output", help="save inventory JSON")
    i.set_defaults(func=cmd_inventory)

    t = sub.add_parser("script", help="print the bpftrace program LiveCVE runs")
    t.set_defaults(func=cmd_script)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    try:
        return args.func(args)
    except (RuntimeError, ValueError, FileNotFoundError, subprocess.CalledProcessError) as e:
        print(f"livecve: error: {e}", file=sys.stderr)
        return 1
