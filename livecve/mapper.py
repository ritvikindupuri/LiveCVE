"""Join CVEs to runtime evidence and assign one tag per (CVE, package).

Tags, strongest first:
  EXECUTED  a program file owned by the vulnerable package was started (execve)
  LOADED    a code file owned by the package entered a running process:
            a shared object mapped executable, or a Python module opened by the interpreter
  DORMANT   no file owned by the package was executed or loaded while LiveCVE watched
  UNMAPPED  LiveCVE could not list the package's files, so it makes no claim
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set

from .inventory import Inventory
from .paths import norm, resolve
from .trace import Observation
from .vulns import SEVERITIES, Vuln

TAGS = ["EXECUTED", "LOADED", "DORMANT", "UNMAPPED"]
TAG_RANK = {t: i for i, t in enumerate(TAGS)}
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SO_RE = re.compile(r"\.so(\.\d+)*$")
PY_CODE = (".py", ".pyc", ".so")
BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/")


@dataclass
class Row:
    cve: str
    pkg: str
    version: str
    severity: str
    fixed: str
    title: str
    kind: str
    tag: str
    evidence: List[str] = field(default_factory=list)
    url: str = ""
    runs_seen: Optional[int] = None
    last_seen: Optional[str] = None

    def to_dict(self) -> Dict:
        d: Dict[str, Any] = asdict(self)
        if d.get("runs_seen") is None:
            d.pop("runs_seen", None)
        if d.get("last_seen") is None:
            d.pop("last_seen", None)
        return d


class Evidence:
    """Runtime observations, canonicalized against the image's symlink table."""

    def __init__(self, obs: Observation, inv: Inventory):
        self.obs = obs
        links = inv.links
        self.exec_paths: Set[str] = set()
        self.exe_names: Set[str] = set()
        for path, exe in obs.execs:
            if path.startswith("/"):
                self.exec_paths.add(resolve(path, links))
            if exe:
                self.exe_names.add(exe)
        self.opened: Set[str] = {resolve(p, links) for p in obs.opens if p.startswith("/")}
        self.mapped_names: Set[str] = set(obs.mmap_exec)
        self.maps: Set[str] = {resolve(p, links) for p in obs.maps if p.startswith("/")}
        # With no mmap probe output we cannot confirm a mapping; fall back to opens.
        self.confirm_mmap = obs.mode == "ebpf" and bool(self.mapped_names)

    def loaded_so(self, path: str) -> bool:
        if self.obs.mode == "procmaps":
            return path in self.maps
        if path not in self.opened:
            return False
        return (not self.confirm_mmap) or posixpath.basename(path) in self.mapped_names

    def interp_exec(self, path: str) -> bool:
        """A script's interpreter shows up only as the new process image name."""
        return path.startswith(BIN_DIRS) and posixpath.basename(path) in self.exe_names


def package_files(v: Vuln, inv: Inventory) -> Optional[List[str]]:
    if v.kind == "os":
        p = inv.os_package(v.pkg)
        return p["files"] if p else None
    if v.kind == "python":
        p = inv.python_package(v.pkg, v.pkg_path)
        return p["files"] if p else None
    if v.pkg_path:
        path = norm(v.pkg_path)
        if path.endswith("/package.json"):
            return inv.files_under(posixpath.dirname(path))
        if path in inv.files or path in inv.links:
            return [path]
    return None


def classify(files: List[str], kind: str, ev: Evidence, inv: Inventory):
    executed, loaded = [], []
    for raw in files:
        path = resolve(raw, inv.links)
        if path in ev.exec_paths:
            executed.append(path)
            continue
        if ev.interp_exec(path):
            executed.append(path + " (matched by process image name)")
            continue
        if SO_RE.search(path) or (kind == "binary" and path in ev.maps):
            if ev.loaded_so(path):
                loaded.append(path)
        elif kind == "python" and path.endswith(PY_CODE) and path in ev.opened:
            loaded.append(path)
    if executed:
        return "EXECUTED", sorted(set(executed))
    if loaded:
        return "LOADED", sorted(set(loaded))
    return "DORMANT", []


def map_cves(vulns: List[Vuln], inv: Inventory, obs: Observation) -> List[Row]:
    ev = Evidence(obs, inv)
    cache: Dict[tuple, tuple] = {}
    rows: List[Row] = []
    for v in vulns:
        key = (v.kind, v.pkg, v.pkg_path)
        if key not in cache:
            files = package_files(v, inv)
            if not files:
                cache[key] = ("UNMAPPED", [])
            else:
                cache[key] = classify(files, v.kind, ev, inv)
        tag, evidence = cache[key]
        rows.append(Row(v.id, v.pkg, v.version, v.severity, v.fixed, v.title, v.kind, tag,
                        evidence[:5], v.url))
    return rank(rows)


def rank(rows: List[Row]) -> List[Row]:
    return sorted(rows, key=lambda r: (TAG_RANK[r.tag], SEV_RANK.get(r.severity, 9), r.pkg, r.cve))


def cve_tags(rows: List[Row]) -> Dict[str, str]:
    """Strongest tag per unique CVE id (one CVE can hit several packages)."""
    best: Dict[str, str] = {}
    for r in rows:
        if r.cve not in best or TAG_RANK[r.tag] < TAG_RANK[best[r.cve]]:
            best[r.cve] = r.tag
    return best


def summary(rows: List[Row]) -> Dict:
    tags = cve_tags(rows)
    by_tag = {t: sum(1 for x in tags.values() if x == t) for t in TAGS}
    sev = {}
    for t in TAGS:
        sev[t] = {s: len({r.cve for r in rows if r.tag == t and tags[r.cve] == t and r.severity == s})
                  for s in SEVERITIES}
    pkgs = {}
    for r in rows:
        pkgs.setdefault(r.pkg, r.tag)
    return {
        "unique_cves": len(tags),
        "findings": len(rows),
        "cves_by_tag": by_tag,
        "cves_by_tag_and_severity": sev,
        "packages_by_tag": {t: sum(1 for x in pkgs.values() if x == t) for t in TAGS},
    }

