"""Path helpers: normalize container paths and resolve symlinks from the image index."""

from __future__ import annotations

import posixpath
from typing import Dict

MAX_HOPS = 40


def norm(path: str) -> str:
    """Return an absolute, normalized container path ("./usr/lib/x" -> "/usr/lib/x")."""
    p = path.strip()
    if p.startswith("./"):
        p = p[1:]
    if not p.startswith("/"):
        p = "/" + p
    p = posixpath.normpath(p)
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    return p


def resolve(path: str, links: Dict[str, str]) -> str:
    """Resolve every symlink in ``path`` using ``links`` (path -> link target).

    Works on directory links too, so "/lib/x86_64-linux-gnu/libc.so.6" becomes
    "/usr/lib/x86_64-linux-gnu/libc.so.6" on merged-usr images.
    """
    parts = [c for c in norm(path).split("/") if c]
    done = ""
    hops = 0
    while parts:
        comp = parts.pop(0)
        if comp == ".":
            continue
        if comp == "..":
            done = posixpath.dirname(done) if done else ""
            continue
        cur = (done + "/" + comp) if done else "/" + comp
        target = links.get(cur)
        if target is not None:
            hops += 1
            if hops > MAX_HOPS:
                return norm(cur + "/" + "/".join(parts)) if parts else cur
            if target.startswith("/"):
                base = ""
            else:
                base = done
            new = [c for c in target.split("/") if c]
            parts = new + parts
            done = base
            continue
        done = cur
    return done or "/"
