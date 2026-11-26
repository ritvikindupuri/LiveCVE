"""Render the LiveCVE logo and architecture diagram (docs/assets/*.png).

Requires cairosvg. Icons: Simple Icons (CC0) for Docker, Trivy, GitHub, Linux;
the bpftrace bee from the eBPF project landscape (ebpf.io); generic line icons
for LiveCVE's own components.
"""

import base64
import os
import re

import cairosvg

from diagram_kit import CARD_H, CARD_W, FONT, arrow, band, card, defs, legend, pill

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "icons")
BRAND = {"docker": "#2496ED", "github": "#181717", "linux": "#222222", "trivy": "#1904DA"}
O, N, S, G = "#F97316", "#1E3A8A", "#475569", "#16A34A"

GENERIC = {
    "traffic": (
        f'<path d="M3 7h13M3 12h18M3 17h10" stroke="{S}" stroke-width="1.8" stroke-linecap="round"/>'
        f'<path d="M14 4l3 3-3 3M18 9l3 3-3 3" fill="none" stroke="{O}" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "list": (
        f'<rect x="4" y="3" width="16" height="18" rx="2" fill="none" stroke="{S}" stroke-width="1.6"/>'
        f'<circle cx="8" cy="8" r="1.2" fill="{O}"/><circle cx="8" cy="12" r="1.2" fill="{O}"/>'
        f'<circle cx="8" cy="16" r="1.2" fill="{O}"/>'
        f'<path d="M11 8h6M11 12h6M11 16h4" stroke="{S}" stroke-width="1.6" stroke-linecap="round"/>'
    ),
    "sampler": (
        f'<rect x="3" y="4" width="18" height="14" rx="2" fill="none" stroke="{S}" stroke-width="1.6"/>'
        f'<path d="M6 14l3-4 3 3 3-5 3 4" fill="none" stroke="{O}" stroke-width="1.8" stroke-linecap="round" '
        'stroke-linejoin="round"/><path d="M9 21h6" stroke="#475569" stroke-width="1.6" stroke-linecap="round"/>'
    ),
    "map": (
        f'<circle cx="6" cy="6" r="2.5" fill="none" stroke="{N}" stroke-width="1.8"/>'
        f'<circle cx="6" cy="18" r="2.5" fill="none" stroke="{N}" stroke-width="1.8"/>'
        f'<circle cx="18" cy="12" r="3" fill="none" stroke="{O}" stroke-width="2"/>'
        f'<path d="M8.3 7.2L15.3 10.8M8.3 16.8L15.3 13.2" stroke="{N}" stroke-width="1.6"/>'
    ),
    "table": (
        f'<rect x="3" y="4" width="18" height="16" rx="2" fill="none" stroke="{S}" stroke-width="1.6"/>'
        f'<path d="M3 9h18M3 14h18M9 4v16" stroke="{S}" stroke-width="1.3"/>'
        f'<path d="M5 6.5h2" stroke="#DC2626" stroke-width="2" stroke-linecap="round"/>'
        f'<path d="M5 11.5h2" stroke="#EAB308" stroke-width="2" stroke-linecap="round"/>'
        f'<path d="M5 16.5h2" stroke="{G}" stroke-width="2" stroke-linecap="round"/>'
    ),
    "doc": (
        f'<path d="M6 3h8l4 4v14H6z" fill="none" stroke="{S}" stroke-width="1.6" stroke-linejoin="round"/>'
        f'<path d="M14 3v4h4" fill="none" stroke="{S}" stroke-width="1.6"/>'
        f'<path d="M9 12h6M9 15h6M9 18h4" stroke="{O}" stroke-width="1.6" stroke-linecap="round"/>'
    ),
}


def brand_icon(name: str) -> str:
    raw = open(os.path.join(ICONS, f"{name}.svg")).read()
    d = re.search(r'<path d="([^"]+)"', raw).group(1)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
            f'<path d="{d}" fill="{BRAND[name]}"/></svg>')


def png_icon(name: str) -> str:
    data = base64.b64encode(open(os.path.join(ICONS, f"{name}.png"), "rb").read()).decode()
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
            f'<image width="24" height="24" href="data:image/png;base64,{data}"/></svg>')


def generic_icon(name: str) -> str:
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{GENERIC[name]}</svg>'


W, H = 1960, 960
BLUE = "#0284C7"
ACCENTS = {"flow": "#94A3B8", "fb": BLUE}

P = {
    "image": (170, 300), "workload": (170, 600),
    "trivy": (500, 190), "inv": (500, 400),
    "target": (850, 520), "tracer": (1130, 520), "sampler": (1130, 730),
    "mapper": (1460, 420),
    "table": (1790, 250), "sarif": (1790, 460), "json": (1790, 670),
}
HW, HH = CARD_W / 2, CARD_H / 2


def L(n):
    return P[n][0] - HW, P[n][1]


def R(n):
    return P[n][0] + HW, P[n][1]


def T(n):
    return P[n][0], P[n][1] - HH


def B(n):
    return P[n][0], P[n][1] + HH


def diagram() -> str:
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
             defs(ACCENTS), f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>']
    top, bh = 40, 800
    for x, w, title in [(50, 240, "INPUTS"), (380, 240, "INVENTORY"), (710, 560, "OBSERVE (KALI HOST)"),
                        (1340, 240, "MAP"), (1670, 240, "REPORT")]:
        parts.append(band(x, top, w, bh, title))
    lab = []
    ix, iy = R("image")
    bus = 335
    parts.append(arrow([(ix, iy), (bus, iy), (bus, P["trivy"][1]), (L("trivy")[0] - 2, P["trivy"][1])]))
    parts.append(arrow([(bus, iy), (bus, P["inv"][1]), (L("inv")[0] - 2, P["inv"][1])]))
    parts.append(arrow([(bus, iy), (bus, 495), (L("target")[0] - 2, 495)]))
    lab += [pill(ix + 34, iy - 26, "image"), pill(665, 495, "start fresh")]
    wx, wy = R("workload")
    parts.append(arrow([(wx, wy), (700, wy), (700, 560), (L("target")[0] - 2, 560)]))
    lab.append(pill(500, wy, "client traffic"))
    parts.append(arrow([R("trivy"), (P["mapper"][0], P["trivy"][1]), (P["mapper"][0], T("mapper")[1] - 2)]))
    lab.append(pill(1000, P["trivy"][1], "CVEs per package"))
    parts.append(arrow([R("inv"), (L("mapper")[0] - 2, P["inv"][1])]))
    lab.append(pill(1000, P["inv"][1], "files per package"))
    parts.append(arrow([R("target"), (L("tracer")[0] - 2, P["tracer"][1])]))
    lab.append(pill(990, P["tracer"][1] - 30, "syscalls"))
    parts.append(arrow([B("target"), (P["target"][0], P["sampler"][1]), (L("sampler")[0] - 2, P["sampler"][1])],
                       accent="fb", color=BLUE, dashed=True))
    lab.append(pill(940, P["sampler"][1], "fallback", color=BLUE, border="#7DD3FC"))
    parts.append(arrow([R("tracer"), (1300, P["tracer"][1]), (1300, 460), (L("mapper")[0] - 2, 460)]))
    lab.append(pill(1300, 490, "events"))
    parts.append(arrow([R("sampler"), (P["mapper"][0], P["sampler"][1]), (P["mapper"][0], B("mapper")[1] + 2)],
                       accent="fb", color=BLUE, dashed=True))
    lab.append(pill(1340, P["sampler"][1], "exe, maps", color=BLUE, border="#7DD3FC"))
    bo = 1615
    for n in ("table", "sarif", "json"):
        y = P[n][1]
        parts.append(arrow([R("mapper"), (bo, P["mapper"][1]), (bo, y), (L(n)[0] - 2, y)]))
    lab.append(pill(bo, 340, "tags"))

    cards = [
        ("image", brand_icon("docker"), "Container image", "old or vulnerable", {}),
        ("workload", generic_icon("traffic"), "Workload", "real client requests", {}),
        ("trivy", brand_icon("trivy"), "Trivy scan", "CVE list (JSON)", {}),
        ("inv", generic_icon("list"), "File inventory", "dpkg, apk, pip", {}),
        ("target", brand_icon("docker"), "Live container", "image under test", {"badge_svg": brand_icon("linux")}),
        ("sampler", generic_icon("sampler"), "/proc maps", "sampling fallback", {"border": BLUE, "dashed": True}),
        ("tracer", png_icon("bpftrace"), "bpftrace", "eBPF in kernel", {"badge_svg": brand_icon("linux")}),
        ("mapper", generic_icon("map"), "Mapper", "file to package", {}),
        ("table", generic_icon("table"), "Ranked table", "fix-first order", {}),
        ("sarif", brand_icon("github"), "Code scanning", "SARIF 2.1.0", {}),
        ("json", generic_icon("doc"), "JSON + report", "Markdown summary", {}),
    ]
    for n, icon, title, sub, kw in cards:
        parts.append(card(*P[n], icon, title, sub, **kw))
    parts.extend(lab)
    leg, end = legend(0, 0, [
        ("line", ("#94A3B8", False, "flow"), "data flow"),
        ("line", (BLUE, True, "fb"), "fallback when eBPF is unavailable"),
        ("icon", generic_icon("map"), "LiveCVE component"),
        ("icon", brand_icon("docker"), "external product"),
    ])
    parts.append(f'<g transform="translate({(W - end + 44) / 2} 890)">{leg}</g>')
    parts.append(f'<text x="{W / 2}" y="{H - 22}" text-anchor="middle" font-family="{FONT}" font-size="13" '
                 f'fill="#94A3B8">Docker, Trivy, GitHub and Linux icons: Simple Icons (CC0). bpftrace icon: '
                 f'ebpf.io project landscape.</text>')
    parts.append("</svg>")
    return "\n".join(parts)


if __name__ == "__main__":
    svg = diagram()
    open(os.path.join(HERE, "architecture.svg"), "w").write(svg)
    cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(HERE, "architecture.png"),
                     output_width=W * 2, output_height=H * 2)
    logo = open(os.path.join(HERE, "logo.svg")).read()
    cairosvg.svg2png(bytestring=logo.encode(), write_to=os.path.join(HERE, "logo.png"),
                     output_width=512, output_height=512)
    print("rendered architecture.png, architecture.svg, logo.png")
