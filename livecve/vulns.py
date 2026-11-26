"""Load scanner output (Trivy or Grype JSON) into one flat list of CVE records."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
OS_TYPES = {"debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon",
            "oracle", "photon", "suse", "wolfi", "chainguard", "deb", "apk", "rpm"}


@dataclass
class Vuln:
    id: str
    pkg: str
    version: str
    severity: str = "UNKNOWN"
    fixed: str = ""
    title: str = ""
    kind: str = "os"          # os | python | binary | other
    pkg_path: str = ""        # scanner's location for language packages
    url: str = ""
    aliases: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return asdict(self)


def _sev(value: Optional[str]) -> str:
    v = (value or "UNKNOWN").upper()
    if v == "NEGLIGIBLE":
        return "LOW"
    return v if v in SEVERITIES else "UNKNOWN"


def _kind_from_trivy(result: Dict) -> str:
    if result.get("Class") == "os-pkgs":
        return "os"
    t = (result.get("Type") or "").lower()
    if t in ("python-pkg", "pip", "pipenv", "poetry"):
        return "python"
    if t in ("gobinary", "rustbinary", "jar", "node-pkg", "gemspec"):
        return "binary" if t in ("gobinary", "rustbinary") else "other"
    return "other"


def parse_trivy(doc: Dict) -> List[Vuln]:
    out: List[Vuln] = []
    for res in doc.get("Results") or []:
        kind = _kind_from_trivy(res)
        target = res.get("Target") or ""
        for v in res.get("Vulnerabilities") or []:
            path = v.get("PkgPath") or ""
            if not path and kind != "os" and "/" in target:
                path = target
            out.append(Vuln(
                id=v.get("VulnerabilityID", ""),
                pkg=v.get("PkgName", ""),
                version=v.get("InstalledVersion", ""),
                severity=_sev(v.get("Severity")),
                fixed=v.get("FixedVersion") or "",
                title=(v.get("Title") or "").strip(),
                kind=kind,
                pkg_path=path,
                url=v.get("PrimaryURL") or "",
            ))
    return out


def parse_grype(doc: Dict) -> List[Vuln]:
    out: List[Vuln] = []
    for m in doc.get("matches") or []:
        art, vul = m.get("artifact") or {}, m.get("vulnerability") or {}
        t = (art.get("type") or "").lower()
        if t in OS_TYPES:
            kind = "os"
        elif t == "python":
            kind = "python"
        elif t in ("go-module", "rust-crate", "binary"):
            kind = "binary"
        else:
            kind = "other"
        locs = art.get("locations") or []
        path = locs[0].get("path", "") if locs and kind != "os" else ""
        fix = vul.get("fix") or {}
        out.append(Vuln(
            id=vul.get("id", ""),
            pkg=art.get("name", ""),
            version=art.get("version", ""),
            severity=_sev(vul.get("severity")),
            fixed=", ".join(fix.get("versions") or []),
            title=(vul.get("description") or "").strip().split("\n")[0][:160],
            kind=kind,
            pkg_path=path,
            url=vul.get("dataSource") or "",
        ))
    return out


def load(path: str) -> List[Vuln]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        doc = json.load(fh)
    return parse_any(doc)


def parse_any(doc: Dict) -> List[Vuln]:
    if "Results" in doc or doc.get("SchemaVersion"):
        return parse_trivy(doc)
    if "matches" in doc:
        return parse_grype(doc)
    raise ValueError("unrecognized scanner JSON: expected Trivy (Results) or Grype (matches)")


def run_trivy(image: str, out_path: str, trivy: str = "trivy") -> List[Vuln]:
    """Scan ``image`` with Trivy and save the raw JSON to ``out_path`` (gzip if it ends in .gz)."""
    raw = out_path[:-3] if out_path.endswith(".gz") else out_path
    subprocess.run([trivy, "image", "--quiet", "--format", "json", "--scanners", "vuln",
                    "--output", raw, image], check=True)
    if raw != out_path:
        with open(raw, "rb") as src, gzip.open(out_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        os.remove(raw)
    return load(out_path)
