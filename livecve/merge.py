"""Merge runtime evidence from several LiveCVE JSON reports.

Strongest tag wins (EXECUTED, then LOADED, then DORMANT, then UNMAPPED).
A finding stays marked as used once any run observed it. DORMANT on a
merged report means not seen in any of the runs, not that the code cannot
be reached.
"""

from __future__ import annotations

import hashlib
import json
import os
from copy import deepcopy
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .mapper import TAGS, TAG_RANK, Row, rank

INDEX = "index.json"


class ImageMismatch(ValueError):
    """Reports do not share the same image name or digest."""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_image(name: Optional[str]) -> str:
    if not name:
        return ""
    n = name.strip()
    for prefix in ("docker.io/library/", "docker.io/", "library/"):
        if n.startswith(prefix):
            n = n[len(prefix):]
            break
    return n


def finding_key(f: Dict) -> Tuple:
    return (f.get("cve") or "", f.get("pkg") or "", f.get("version") or "", f.get("kind") or "")


def report_fingerprint(doc: Dict) -> str:
    parts = [
        normalize_image(doc.get("image")),
        str(doc.get("digest") or doc.get("image_id") or doc.get("image_digest") or ""),
        str(doc.get("duration") or ""),
        str(doc.get("mode") or ""),
        str(doc.get("workload") or ""),
        str(doc.get("started_at") or ""),
    ]
    findings = sorted(
        (f.get("cve"), f.get("pkg"), f.get("version"), f.get("tag"))
        for f in doc.get("findings") or []
    )
    raw = json.dumps([parts, findings], separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def load_report(path: str) -> Dict:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or "findings" not in doc:
        raise ValueError(f"{path} is not a LiveCVE JSON report (missing findings)")
    doc = deepcopy(doc)
    # Keep the path as the caller named it so reports do not embed a machine-local absolute path.
    doc["_source"] = path
    doc["fingerprint"] = report_fingerprint(doc)
    return doc


def digest_of(doc: Dict) -> Optional[str]:
    d = doc.get("digest") or doc.get("image_id") or doc.get("image_digest")
    return d or None


def _later(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if not a:
        return b
    if not b:
        return a

    def parse(s: str) -> datetime:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))

    try:
        return a if parse(a) >= parse(b) else b
    except ValueError:
        return b or a


def check_images(docs: List[Dict], allow_mismatch: bool = False) -> Tuple[str, Optional[str], List[str]]:
    """Return (image, digest, warnings). Raise ImageMismatch unless overridden."""
    warnings: List[str] = []
    images = [normalize_image(d.get("image")) or "?" for d in docs]
    digests = [digest_of(d) for d in docs]
    unique_images = sorted(set(images))
    present_digests = sorted(set(d for d in digests if d))

    conflict = ""
    if len(unique_images) > 1:
        conflict = f"reports are for different images: {', '.join(unique_images)}"
    elif len(present_digests) > 1:
        conflict = (f"reports are for the same image name ({unique_images[0]}) "
                    f"but different digests: {', '.join(present_digests)}")

    if conflict and not allow_mismatch:
        raise ImageMismatch(conflict + ". Pass --allow-mismatch to merge them anyway.")
    if conflict:
        warnings.append(conflict + ". Merging anyway because --allow-mismatch was set.")

    image = unique_images[0] if len(unique_images) == 1 else ", ".join(unique_images)
    digest = present_digests[0] if len(present_digests) == 1 else None
    return image, digest, warnings


def _observed(tag: str) -> bool:
    return tag in ("EXECUTED", "LOADED")


def _dedupe(docs: List[Dict]) -> Tuple[List[Dict], int]:
    seen = set()
    unique: List[Dict] = []
    skipped = 0
    for d in docs:
        fp = d.get("fingerprint") or report_fingerprint(d)
        d["fingerprint"] = fp
        if fp in seen:
            skipped += 1
            continue
        seen.add(fp)
        unique.append(d)
    return unique, skipped


def merge_docs(docs: List[Dict], allow_mismatch: bool = False) -> Tuple[List[Row], Dict]:
    if not docs:
        raise ValueError("no reports to merge")
    docs, skipped = _dedupe(docs)
    image, digest, warnings = check_images(docs, allow_mismatch=allow_mismatch)

    merged: Dict[Tuple, Dict] = {}
    for doc in docs:
        started = doc.get("started_at")
        for f in doc.get("findings") or []:
            key = finding_key(f)
            tag = f.get("tag") or "UNMAPPED"
            ev = [e for e in (f.get("evidence") or []) if e]
            if key not in merged:
                merged[key] = {
                    "cve": f.get("cve") or "",
                    "pkg": f.get("pkg") or "",
                    "version": f.get("version") or "",
                    "severity": f.get("severity") or "",
                    "fixed": f.get("fixed") or "",
                    "title": f.get("title") or "",
                    "kind": f.get("kind") or "",
                    "tag": tag,
                    "evidence": ev[:],
                    "url": f.get("url") or "",
                    "runs_seen": 1 if _observed(tag) else 0,
                    "last_seen": started if (started and _observed(tag)) else None,
                }
                continue
            entry = merged[key]
            for fld in ("severity", "fixed", "title", "url", "kind"):
                if not entry.get(fld) and f.get(fld):
                    entry[fld] = f[fld]
            if TAG_RANK.get(tag, len(TAGS)) < TAG_RANK.get(entry["tag"], len(TAGS)):
                entry["tag"] = tag
            for e in ev:
                if e not in entry["evidence"]:
                    entry["evidence"].append(e)
            entry["evidence"] = entry["evidence"][:5]
            if _observed(tag):
                entry["runs_seen"] += 1
                entry["last_seen"] = _later(entry.get("last_seen"), started)

    rows = rank([
        Row(e["cve"], e["pkg"], e["version"], e["severity"], e["fixed"], e["title"], e["kind"],
            e["tag"], e["evidence"][:5], e["url"], e["runs_seen"], e.get("last_seen"))
        for e in merged.values()
    ])

    total_watched = sum(int(d["duration"]) for d in docs if isinstance(d.get("duration"), (int, float)))
    modes: List[str] = []
    for d in docs:
        m = d.get("mode")
        if m and m not in modes:
            modes.append(m)
    workloads: List[str] = []
    for d in docs:
        w = d.get("workload")
        if w and w not in workloads:
            workloads.append(w)
    notes: List[str] = []
    for d in docs:
        for n in d.get("notes") or []:
            if n not in notes:
                notes.append(n)
    notes.extend(warnings)
    if skipped:
        notes.append(f"skipped {skipped} duplicate report(s) with the same fingerprint")

    run_history = []
    for i, d in enumerate(docs, start=1):
        run_history.append({
            "run": i,
            "source": d.get("_source") or d.get("source"),
            "image": d.get("image"),
            "digest": digest_of(d),
            "duration": d.get("duration"),
            "mode": d.get("mode"),
            "workload": d.get("workload"),
            "started_at": d.get("started_at"),
        })

    meta: Dict = {
        "image": image if image != "?" else (docs[0].get("image") or "?"),
        "digest": digest,
        "workload": "; ".join(workloads) if workloads else None,
        "duration": total_watched,
        "mode": modes[0] if len(modes) == 1 else ("mixed" if modes else None),
        "notes": notes,
        "merged": len(docs) >= 2,
        "runs": len(docs),
        "total_watched": total_watched,
        "run_history": run_history,
        "modes": modes,
    }
    return rows, meta


def store_path(directory: str) -> str:
    return os.path.join(directory, INDEX)


def load_store(directory: str) -> Dict:
    path = store_path(directory)
    if not os.path.exists(path):
        return {"tool": "LiveCVE", "images": {}}
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    if not isinstance(store, dict):
        raise ValueError(f"{path} is not a LiveCVE evidence store")
    store.setdefault("images", {})
    return store


def save_store(directory: str, store: Dict) -> None:
    os.makedirs(directory, exist_ok=True)
    path = store_path(directory)
    tmp = path + ".tmp"
    store = dict(store)
    store["tool"] = "LiveCVE"
    store["updated_at"] = now_utc()
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(store, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def _docs_from_entry(entry: Optional[Dict]) -> List[Dict]:
    if not entry:
        return []
    docs = []
    for run in entry.get("runs") or []:
        doc = deepcopy(run)
        doc.setdefault("image", entry.get("image"))
        if entry.get("digest") and not digest_of(doc):
            doc["digest"] = entry["digest"]
        doc["findings"] = deepcopy(run.get("findings") or [])
        doc["fingerprint"] = run.get("fingerprint") or report_fingerprint(doc)
        docs.append(doc)
    return docs


def _entry_from_docs(docs: List[Dict], image: str) -> Dict:
    _, digest, _ = check_images(docs, allow_mismatch=True)
    runs = []
    for d in docs:
        runs.append({
            "fingerprint": d.get("fingerprint") or report_fingerprint(d),
            "source": d.get("_source") or d.get("source"),
            "started_at": d.get("started_at"),
            "added_at": d.get("added_at") or now_utc(),
            "duration": d.get("duration"),
            "mode": d.get("mode"),
            "workload": d.get("workload"),
            "notes": d.get("notes") or [],
            "image": d.get("image") or image,
            "digest": digest_of(d),
            "findings": d.get("findings") or [],
        })
    return {"image": image, "digest": digest, "runs": runs}


def add_reports_to_store(
    directory: str,
    docs: List[Dict],
    image: Optional[str] = None,
    allow_mismatch: bool = False,
) -> Tuple[List[Row], Dict]:
    """Add reports to an evidence store and return the cumulative merge for that image."""
    os.makedirs(directory, exist_ok=True)
    store = load_store(directory)
    images = store.get("images") or {}

    if not docs:
        if image:
            key = normalize_image(image)
        elif len(images) == 1:
            key = next(iter(images))
        elif not images:
            raise ValueError("evidence directory is empty; pass a livecve.json report first")
        else:
            raise ValueError("evidence directory has multiple images; pass --image or a report")
        if key not in images:
            raise ValueError(f"no stored evidence for image {image or key}")
        rows, meta = merge_docs(_docs_from_entry(images[key]), allow_mismatch=allow_mismatch)
        meta["evidence_dir"] = os.path.abspath(directory)
        return rows, meta

    img, digest, _ = check_images(docs, allow_mismatch=allow_mismatch)
    if image:
        named = normalize_image(image)
        if named and normalize_image(img) not in ("", "?", named) and not allow_mismatch:
            raise ImageMismatch(f"--image {image} does not match report image {img}")
        if named:
            img = named
    key = normalize_image(img) or "unknown"

    stored_docs = _docs_from_entry(images.get(key))
    if stored_docs:
        check_images(stored_docs + docs, allow_mismatch=allow_mismatch)

    existing = {d.get("fingerprint") or report_fingerprint(d) for d in stored_docs}
    added = 0
    for doc in docs:
        fp = doc.get("fingerprint") or report_fingerprint(doc)
        doc["fingerprint"] = fp
        if fp in existing:
            continue
        if not doc.get("added_at"):
            doc["added_at"] = now_utc()
        existing.add(fp)
        stored_docs.append(doc)
        added += 1

    store.setdefault("images", {})[key] = _entry_from_docs(stored_docs, key)
    save_store(directory, store)
    rows, meta = merge_docs(stored_docs, allow_mismatch=allow_mismatch)
    meta["evidence_dir"] = os.path.abspath(directory)
    if added:
        meta.setdefault("notes", []).append(f"added {added} new run(s) to the evidence store")
    return rows, meta
