"""Build a file inventory of an image: which files each package owns.

Input is the image root filesystem as a tar stream (``docker export``).
Sources of package-to-file ownership:
  - Debian / Ubuntu: /var/lib/dpkg/info/<pkg>.list
  - Alpine: /lib/apk/db/installed (P:, F:, R: records)
  - Python: <name>.dist-info/RECORD
Language packages found by the scanner (Go binaries, jars, node modules) are
mapped later from the scanner's own package path.
"""

from __future__ import annotations

import gzip
import json
import posixpath
import re
import subprocess
import tarfile
from typing import IO, Dict, List, Optional

from .paths import norm, resolve

DPKG_LIST = re.compile(r"^/var/lib/dpkg/info/([^/]+)\.list$")
RECORD = re.compile(r"^(/.*?/([^/]+)\.dist-info)/RECORD$")


def _keep_content(path: str) -> bool:
    return bool(
        DPKG_LIST.match(path)
        or path == "/lib/apk/db/installed"
        or RECORD.match(path)
        or (path.endswith("/METADATA") and ".dist-info/" in path)
    )


class Inventory:
    """Package ownership plus the symlink table of one image."""

    def __init__(self, image: str = "", packages: Optional[Dict[str, Dict]] = None,
                 links: Optional[Dict[str, str]] = None, files: Optional[List[str]] = None):
        self.image = image
        # key -> {"name", "kind": os|python, "files": [...], "source"}
        self.packages: Dict[str, Dict] = packages or {}
        self.links: Dict[str, str] = links or {}
        self.files = set(files or [])

    # ---- construction -------------------------------------------------
    @classmethod
    def from_tar(cls, fileobj: IO[bytes], image: str = "") -> "Inventory":
        inv = cls(image=image)
        contents: Dict[str, str] = {}
        with tarfile.open(fileobj=fileobj, mode="r|*") as tf:
            for m in tf:
                path = norm(m.name)
                if m.issym():
                    inv.links[path] = m.linkname
                elif m.islnk():
                    inv.links[path] = norm(m.linkname)
                    inv.files.add(path)
                elif m.isfile():
                    inv.files.add(path)
                    if _keep_content(path):
                        fh = tf.extractfile(m)
                        if fh is not None:
                            contents[path] = fh.read().decode("utf-8", "replace")
        inv._parse(contents)
        return inv

    @classmethod
    def from_image(cls, image: str, docker: str = "docker") -> "Inventory":
        cid = subprocess.run([docker, "create", image], check=True, capture_output=True,
                             text=True).stdout.strip()
        try:
            proc = subprocess.Popen([docker, "export", cid], stdout=subprocess.PIPE)
            assert proc.stdout is not None
            inv = cls.from_tar(proc.stdout, image=image)
            proc.wait()
        finally:
            subprocess.run([docker, "rm", "-f", cid], capture_output=True)
        return inv

    def _parse(self, contents: Dict[str, str]) -> None:
        for path, text in contents.items():
            m = DPKG_LIST.match(path)
            if m:
                name = m.group(1).split(":")[0]
                files = [norm(l) for l in text.splitlines() if l.strip() and l.strip() != "/."]
                files = [f for f in files if self._exists(f)]
                pkg = self.packages.setdefault("os:" + name, {"name": name, "kind": "os",
                                                              "files": [], "source": "dpkg"})
                pkg["files"].extend(files)
        if "/lib/apk/db/installed" in contents:
            for name, files in parse_apk(contents["/lib/apk/db/installed"]).items():
                self.packages["os:" + name] = {"name": name, "kind": "os", "files": files,
                                               "source": "apk"}
        for path, text in contents.items():
            m = RECORD.match(path)
            if not m:
                continue
            distinfo = m.group(1)
            meta = contents.get(distinfo + "/METADATA", "")
            name = _meta_name(meta) or m.group(2).rsplit("-", 1)[0]
            site = posixpath.dirname(distinfo)
            files = []
            for line in text.splitlines():
                rel = line.split(",")[0].strip()
                if rel:
                    files.append(norm(posixpath.join(site, rel)))
            self.packages[distinfo] = {"name": name, "kind": "python", "files": files,
                                       "source": "dist-info", "distinfo": distinfo}

    def _exists(self, path: str) -> bool:
        """True for regular files and links, also when reached through a directory symlink."""
        return path in self.files or path in self.links or resolve(path, self.links) in self.files

    # ---- lookup ---------------------------------------------------------
    def os_package(self, name: str) -> Optional[Dict]:
        return self.packages.get("os:" + name)

    def python_package(self, name: str, pkg_path: str = "") -> Optional[Dict]:
        if pkg_path:
            d = norm(pkg_path)
            while d not in ("/", ""):
                if d in self.packages:
                    return self.packages[d]
                d = posixpath.dirname(d)
        want = canon_name(name)
        for p in self.packages.values():
            if p["kind"] == "python" and canon_name(p["name"]) == want:
                return p
        return None

    def files_under(self, prefix: str) -> List[str]:
        prefix = norm(prefix).rstrip("/") + "/"
        return sorted(f for f in self.files if f.startswith(prefix))

    # ---- persistence ----------------------------------------------------
    def to_dict(self) -> Dict:
        return {"image": self.image, "packages": self.packages, "links": self.links,
                "files": sorted(self.files)}

    @classmethod
    def from_dict(cls, doc: Dict) -> "Inventory":
        return cls(doc.get("image", ""), doc.get("packages"), doc.get("links"), doc.get("files"))

    def save(self, path: str) -> None:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "wt", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh)

    @classmethod
    def load(cls, path: str) -> "Inventory":
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


def parse_apk(text: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    name, cur_dir = None, ""
    for line in text.splitlines():
        if not line.strip():
            name, cur_dir = None, ""
            continue
        key, _, val = line.partition(":")
        if key == "P":
            name = val
            out.setdefault(name, [])
        elif key == "F":
            cur_dir = val
        elif key == "R" and name:
            out[name].append(norm(posixpath.join(cur_dir, val)))
    return out


def _meta_name(meta: str) -> str:
    for line in meta.splitlines():
        if line.startswith("Name:"):
            return line.split(":", 1)[1].strip()
        if not line.strip():
            break
    return ""


def canon_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()
