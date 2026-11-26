"""Render terminal-style PNGs from the captured demo output in examples/*-run.txt.

The text is copied line for line from the real run logs. Only whole sections are
selected; nothing is edited.
"""

import os
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "docs", "assets", "screenshots")
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 18)
BOLD = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 18)
UI = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 16)
BG, FG, DIM = (13, 17, 23), (201, 209, 217), (110, 118, 129)
TAGC = {"EXECUTED": (255, 123, 114), "LOADED": (227, 179, 65), "DORMANT": (63, 185, 80),
        "UNMAPPED": DIM}
HEAD = (121, 192, 255)
WRAP = 132
ELIDE = "\0..."
SECTIONS = ("Target", "Summary", "Evidence (first file seen per package)", "Limits")


def blocks(path):
    """Split a run log into named sections: log, Target, Summary, Ranked, Evidence, Limits."""
    lines = open(os.path.join(ROOT, path)).read().splitlines()
    out, cur = {"log": []}, "log"
    for line in lines:
        if line.startswith("LiveCVE 0.1.0"):
            cur = "title"
        elif line in SECTIONS:
            cur = line.split(" ")[0]
        elif line.startswith("Ranked findings"):
            cur = "Ranked"
        elif line.startswith("Wrote "):
            cur = "wrote"
        out.setdefault(cur, []).append(line)
    for k in out:
        while out[k] and not out[k][-1].strip():
            out[k].pop()
    return out


def wrap(lines):
    res = []
    for line in lines:
        if line == ELIDE or len(line) <= WRAP:
            res.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        parts = textwrap.wrap(line.strip(), WRAP - indent - 4)
        res.append(" " * indent + parts[0])
        res.extend(" " * (indent + 4) + p for p in parts[1:])
    return res


def render(name, title, lines):
    lines = wrap(lines)
    lh, pad, bar = 26, 26, 40
    cw = FONT.getlength("M")
    width = max(int(max((len(l) for l in lines if l != ELIDE), default=80) * cw + pad * 2), 900)
    height = bar + pad * 2 + lh * len(lines)
    img = Image.new("RGB", (width + 40, height + 40), (240, 243, 246))
    d = ImageDraw.Draw(img)
    x0, y0 = 20, 20
    d.rounded_rectangle([x0, y0, x0 + width, y0 + height], 12, fill=BG)
    d.rounded_rectangle([x0, y0, x0 + width, y0 + bar], 12, fill=(33, 38, 45))
    d.rectangle([x0, y0 + bar - 12, x0 + width, y0 + bar], fill=(33, 38, 45))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([x0 + 16 + i * 22, y0 + 14, x0 + 28 + i * 22, y0 + 26], fill=c)
    tw = d.textlength(title, font=UI)
    d.text((x0 + (width - tw) / 2, y0 + 11), title, font=UI, fill=(160, 168, 178))
    y = y0 + bar + pad
    for line in lines:
        x = x0 + pad
        s = line.lstrip()
        lead = len(line) - len(s)
        first, _, rest = s.partition(" ")
        if line == ELIDE:
            d.text((x, y), "  ...", font=FONT, fill=DIM)
        elif s.startswith("$ "):
            d.text((x, y), s, font=BOLD, fill=(126, 231, 135))
        elif first in TAGC:
            d.text((x + lead * cw, y), first, font=BOLD, fill=TAGC[first])
            d.text((x + (lead + len(first)) * cw, y), " " + rest, font=FONT, fill=FG)
        elif lead == 0 and (s in SECTIONS or s.startswith(("LiveCVE 0.1.0", "Ranked findings"))):
            d.text((x, y), s, font=BOLD, fill=HEAD)
        elif s.startswith("[livecve]"):
            d.text((x + lead * cw, y), s, font=FONT, fill=DIM)
        elif "FALLBACK" in s:
            d.text((x + lead * cw, y), s, font=BOLD, fill=(210, 150, 255))
        else:
            d.text((x + lead * cw, y), s, font=FONT, fill=FG)
        y += lh
    img.save(os.path.join(OUT, name))
    print("wrote", name, img.size)


CMD = {
    "nginx": "$ livecve scan nginx:1.21.0 --mode ebpf --duration 45 --workload \"$HTTP_NGINX\"",
    "redis": "$ livecve scan redis:6.2.0 --mode ebpf --duration 45 --workload \"$REDIS_BENCH\"",
    "pyapp": "$ livecve scan livecve-demo-pyapp:old --mode ebpf --duration 45 --workload \"$HTTP_PYAPP\"",
    "nginx-fallback": "$ livecve scan nginx:1.21.0 --mode procmaps --duration 45 --workload \"$HTTP_NGINX\"",
}


def fig(run, ranked_rows, evidence=True):
    b = blocks(f"examples/{run}-run.txt")
    lines = [CMD[run], ""] + b["title"] + [""] + b["Target"] + [""] + b["Summary"] + [""]
    lines += b["Ranked"][: 2 + ranked_rows]
    if evidence:
        lines += [""] + b["Evidence"]
    return lines


def dormant_python():
    """Rows of the full pyapp report for the Python packages the app never imports."""
    rows = open(os.path.join(ROOT, "examples/pyapp/report.txt")).read().splitlines()
    keep = [r for r in rows if r.strip().startswith("DORMANT") and
            any(f" {p} " in r for p in ("PyYAML", "Pillow", "cryptography")) and
            (" CRITICAL " in r or " HIGH " in r)]
    return (["$ grep -E 'DORMANT +(CRITICAL|HIGH) .*(PyYAML|Pillow|cryptography) ' examples/pyapp/report.txt", ""]
            + keep[:12] + ([ELIDE] if len(keep) > 12 else []))


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    render("nginx.png", "nginx:1.21.0 under HTTP load (eBPF)", fig("nginx", 9))
    render("redis.png", "redis:6.2.0 under redis-benchmark (eBPF)", fig("redis", 6))
    render("pyapp.png", "livecve-demo-pyapp:old under HTTP load (eBPF)", fig("pyapp", 4))
    render("pyapp-dormant.png", "Python packages installed but never imported", dormant_python())
    render("nginx-fallback.png", "nginx:1.21.0, /proc maps fallback", fig("nginx-fallback", 4))
