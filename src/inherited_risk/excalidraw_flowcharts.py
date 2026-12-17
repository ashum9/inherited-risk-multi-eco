# SPDX-License-Identifier: MIT
"""Authentic Excalidraw scene (.excalidraw) & hand-drawn SVG generator for BEAR.

Uses zero third-party dependencies (Python stdlib only) to generate deterministic
Excalidraw v2 scenes alongside sketchy double-stroke Excalifont SVGs.
"""

from __future__ import annotations

import hashlib
import json
import math
from html import escape
from pathlib import Path
from typing import Any

EXCALIFONT = "'Excalifont', 'Comic Sans MS', 'Bradley Hand', 'Chalkboard SE', cursive"
MONO_FONT = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace"

PALETTE: dict[str, tuple[str, str, str, str]] = {
    "blue": ("#e7f5ff", "#1971c2", "#1864ab", "#1e293b"),
    "green": ("#ebfbee", "#2f9e44", "#2b8a3e", "#1e293b"),
    "amber": ("#fff9db", "#e67700", "#d9480f", "#26251e"),
    "red": ("#ffe3e3", "#e03131", "#c92a2a", "#1e293b"),
    "violet": ("#f3f0ff", "#6741d9", "#5f3dc4", "#1e293b"),
    "teal": ("#e6fcf5", "#0c8599", "#0b7285", "#1e293b"),
    "slate": ("#f8f9fa", "#495057", "#212529", "#495057"),
}


def _jitter(seed_str: str, salt: int, mag: float = 1.35) -> float:
    h = hashlib.sha256(f"{seed_str}:{salt}".encode()).digest()
    val = int.from_bytes(h[:4], "big") / 0xFFFFFFFF
    return (val * 2.0 - 1.0) * mag


def _rough_line_path(
    x1: float, y1: float, x2: float, y2: float, seed: str, pass_idx: int = 0
) -> str:
    mx = (x1 + x2) / 2.0 + _jitter(seed, pass_idx * 10 + 1, 1.2)
    my = (y1 + y2) / 2.0 + _jitter(seed, pass_idx * 10 + 2, 1.2)
    sx = x1 + _jitter(seed, pass_idx * 10 + 3, 0.6)
    sy = y1 + _jitter(seed, pass_idx * 10 + 4, 0.6)
    ex = x2 + _jitter(seed, pass_idx * 10 + 5, 0.6)
    ey = y2 + _jitter(seed, pass_idx * 10 + 6, 0.6)
    return f"M {sx:.1f} {sy:.1f} Q {mx:.1f} {my:.1f} {ex:.1f} {ey:.1f}"


def _rough_rect_paths(
    x: float, y: float, w: float, h: float, seed: str, r: float = 10.0
) -> tuple[str, str, str]:
    r = min(r, w * 0.18, h * 0.25)
    fill_d = (
        f"M {x + r:.1f} {y:.1f} L {x + w - r:.1f} {y:.1f} "
        f"Q {x + w:.1f} {y:.1f} {x + w:.1f} {y + r:.1f} "
        f"L {x + w:.1f} {y + h - r:.1f} "
        f"Q {x + w:.1f} {y + h:.1f} {x + w - r:.1f} {y + h:.1f} "
        f"L {x + r:.1f} {y + h:.1f} "
        f"Q {x:.1f} {y + h:.1f} {x:.1f} {y + h - r:.1f} "
        f"L {x:.1f} {y + r:.1f} "
        f"Q {x:.1f} {y:.1f} {x + r:.1f} {y:.1f} Z"
    )
    edges = [
        (x + r * 0.5, y, x + w - r * 0.5, y),
        (x + w, y + r * 0.5, x + w, y + h - r * 0.5),
        (x + w - r * 0.5, y + h, x + r * 0.5, y + h),
        (x, y + h - r * 0.5, x, y + r * 0.5),
    ]
    p1 = " ".join(
        _rough_line_path(ax, ay, bx, by, f"{seed}:e{idx}", 0)
        for idx, (ax, ay, bx, by) in enumerate(edges)
    )
    p2 = " ".join(
        _rough_line_path(ax, ay, bx, by, f"{seed}:e{idx}", 1)
        for idx, (ax, ay, bx, by) in enumerate(edges)
    )
    return fill_d, p1, p2


def _rough_arrow(
    pts: list[tuple[float, float]],
    seed: str,
    color: str = "#343a40",
    dashed: bool = False,
    label: str | None = None,
    label_pos: tuple[float, float] | None = None,
    pill_bg: str = "#ffffff",
) -> tuple[list[str], list[dict[str, Any]]]:
    svg_lines: list[str] = []
    dash_attr = ' stroke-dasharray="7 5"' if dashed else ""

    if len(pts) == 2:
        (x1, y1), (x2, y2) = pts
        dx, dy = x2 - x1, y2 - y1
        dist = max(1.0, math.hypot(dx, dy))
        nx, ny = -dy / dist, dx / dist
        curve_mag = min(7.0, dist * 0.04) * _jitter(seed, 77, 1.0)
        mx = (x1 + x2) / 2.0 + nx * curve_mag
        my = (y1 + y2) / 2.0 + ny * curve_mag
        path1 = f"M {x1:.1f} {y1:.1f} Q {mx:.1f} {my:.1f} {x2:.1f} {y2:.1f}"
        path2 = (
            f"M {x1 + 0.5:.1f} {y1 + 0.4:.1f} "
            f"Q {mx - 0.5:.1f} {my + 0.6:.1f} {x2:.1f} {y2:.1f}"
        )
        ang = math.atan2(y2 - my, x2 - mx)
    else:
        segs1 = []
        segs2 = []
        for i in range(len(pts) - 1):
            a, b = pts[i], pts[i + 1]
            segs1.append(_rough_line_path(a[0], a[1], b[0], b[1], f"{seed}:s{i}", 0))
            segs2.append(_rough_line_path(a[0], a[1], b[0], b[1], f"{seed}:s{i}", 1))
        path1 = " ".join(segs1)
        path2 = " ".join(segs2)
        a, b = pts[-2], pts[-1]
        ang = math.atan2(b[1] - a[1], b[0] - a[0])

    ex, ey = pts[-1]
    head_len = 10.0
    spread = 0.45
    hx1 = ex - head_len * math.cos(ang - spread)
    hy1 = ey - head_len * math.sin(ang - spread)
    hx2 = ex - head_len * math.cos(ang + spread)
    hy2 = ey - head_len * math.sin(ang + spread)
    head_d = f"M {hx1:.1f} {hy1:.1f} L {ex:.1f} {ey:.1f} L {hx2:.1f} {hy2:.1f}"

    svg_lines.append(
        f'  <path d="{path1}" fill="none" stroke="{color}" stroke-width="1.85" '
        f'stroke-linecap="round" stroke-linejoin="round"{dash_attr}/>'
    )
    svg_lines.append(
        f'  <path d="{path2}" fill="none" stroke="{color}" stroke-width="1.1" '
        f'stroke-linecap="round" opacity="0.58"{dash_attr}/>'
    )
    svg_lines.append(
        f'  <path d="{head_d}" fill="none" stroke="{color}" stroke-width="2.0" '
        f'stroke-linecap="round" stroke-linejoin="round"/>'
    )

    if label:
        lx, ly = label_pos if label_pos else (
            sum(p[0] for p in pts) / len(pts),
            sum(p[1] for p in pts) / len(pts),
        )
        bw = max(56.0, len(label) * 6.8 + 16.0)
        svg_lines.append(
            f'  <rect x="{lx - bw / 2:.1f}" y="{ly - 11:.1f}" width="{bw:.1f}" height="21" '
            f'rx="6" fill="{pill_bg}" stroke="{color}" stroke-width="1.0" opacity="0.96"/>'
        )
        svg_lines.append(
            f'  <text x="{lx:.1f}" y="{ly + 3.5:.1f}" text-anchor="middle" '
            f'font-family="{EXCALIFONT}" font-size="11.2" font-weight="600" fill="{color}">'
            f"{escape(label)}</text>"
        )

    x0, y0 = pts[0]
    rel_pts = [[round(px - x0, 1), round(py - y0, 1)] for px, py in pts]
    xs = [p[0] for p in rel_pts]
    ys = [p[1] for p in rel_pts]
    exc_elems: list[dict[str, Any]] = [
        {
            "id": f"arr-{seed}",
            "type": "arrow",
            "x": x0,
            "y": y0,
            "width": max(1.0, max(xs) - min(xs)),
            "height": max(1.0, max(ys) - min(ys)),
            "angle": 0,
            "strokeColor": color,
            "backgroundColor": "transparent",
            "fillStyle": "solid",
            "strokeWidth": 2,
            "strokeStyle": "dashed" if dashed else "solid",
            "roughness": 1,
            "opacity": 100,
            "points": rel_pts,
            "startArrowhead": None,
            "endArrowhead": "arrow",
            "seed": abs(hash(seed)) % 1000000,
        }
    ]
    return svg_lines, exc_elems


def _rough_box(
    *,
    x: float,
    y: float,
    w: float,
    h: float,
    tone: str,
    title: str,
    lines: list[str],
    seed: str,
    badge: str | None = None,
    dashed: bool = False,
) -> tuple[list[str], list[dict[str, Any]]]:
    fill_col, stroke_col, title_col, body_col = PALETTE[tone]
    fill_d, p1, p2 = _rough_rect_paths(x, y, w, h, seed)
    dash_attr = ' stroke-dasharray="6 4"' if dashed else ""

    svg: list[str] = [
        f'  <path d="{fill_d}" fill="{fill_col}" opacity="0.96"/>',
        f'  <path d="M {x + 8:.1f} {y + 16:.1f} L {x + 16:.1f} {y + 8:.1f} '
        f'M {x + 8:.1f} {y + 24:.1f} L {x + 24:.1f} {y + 8:.1f}" '
        f'stroke="{stroke_col}" stroke-width="1.0" opacity="0.22" stroke-linecap="round"/>',
        f'  <path d="{p1}" fill="none" stroke="{stroke_col}" stroke-width="1.95" stroke-linecap="round"{dash_attr}/>',
        f'  <path d="{p2}" fill="none" stroke="{stroke_col}" stroke-width="1.1" stroke-linecap="round" opacity="0.58"{dash_attr}/>',
    ]

    cx = x + w / 2.0
    if badge:
        bw = max(56.0, len(badge) * 6.8 + 14.0)
        bx = x + w - bw - 10.0
        by = y - 10.0
        svg.append(
            f'  <rect x="{bx:.1f}" y="{by:.1f}" width="{bw:.1f}" height="19" rx="9" fill="{stroke_col}"/>'
        )
        svg.append(
            f'  <text x="{bx + bw / 2.0:.1f}" y="{by + 13:.1f}" text-anchor="middle" '
            f'font-family="{MONO_FONT}" font-size="9.4" font-weight="700" fill="#ffffff">'
            f"{escape(badge)}</text>"
        )

    title_fs = 12.2 if len(title) > 50 else (13.0 if len(title) > 36 else 13.8)
    top_y = y + 23.0
    svg.append(
        f'  <text x="{cx:.1f}" y="{top_y:.1f}" text-anchor="middle" '
        f'font-family="{EXCALIFONT}" font-size="{title_fs:.1f}" font-weight="700" fill="{title_col}">'
        f"{escape(title)}</text>"
    )
    for idx, line in enumerate(lines):
        ly = top_y + 17.5 + idx * 15.0
        body_fs = 10.1 if len(line) > 54 else (10.7 if len(line) > 30 else 11.4)
        svg.append(
            f'  <text x="{cx:.1f}" y="{ly:.1f}" text-anchor="middle" '
            f'font-family="{EXCALIFONT}" font-size="{body_fs:.1f}" fill="{body_col}">'
            f"{escape(line)}</text>"
        )

    text_body = "\n".join([title] + lines)
    exc_elems: list[dict[str, Any]] = [
        {
            "id": f"rect-{seed}",
            "type": "rectangle",
            "x": x,
            "y": y,
            "width": w,
            "height": h,
            "angle": 0,
            "strokeColor": stroke_col,
            "backgroundColor": fill_col,
            "fillStyle": "hachure",
            "strokeWidth": 2,
            "strokeStyle": "dashed" if dashed else "solid",
            "roughness": 1,
            "opacity": 100,
            "roundness": {"type": 3},
            "seed": abs(hash(seed)) % 1000000,
        },
        {
            "id": f"txt-{seed}",
            "type": "text",
            "x": x + 10,
            "y": y + 10,
            "width": w - 20,
            "height": h - 20,
            "angle": 0,
            "strokeColor": title_col,
            "backgroundColor": "transparent",
            "fillStyle": "solid",
            "strokeWidth": 1,
            "roughness": 1,
            "opacity": 100,
            "text": text_body,
            "fontSize": 15,
            "fontFamily": 5,
            "textAlign": "center",
            "verticalAlign": "middle",
            "seed": abs(hash(seed + "t")) % 1000000,
        },
    ]
    return svg, exc_elems


def _assemble_scene(
    *,
    w: int,
    h: int,
    kicker: str,
    title: str,
    parts: list[tuple[list[str], list[dict[str, Any]]]],
) -> tuple[str, dict[str, Any]]:
    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'role="img" aria-label="{escape(title)}">',
        f"  <title>{escape(title)}</title>",
        "  <defs>",
        '    <pattern id="ex-dots" width="20" height="20" patternUnits="userSpaceOnUse">',
        '      <circle cx="2" cy="2" r="0.9" fill="#d0cdc4" opacity="0.7"/>',
        "    </pattern>",
        "  </defs>",
        f'  <rect x="0" y="0" width="{w}" height="{h}" rx="12" fill="#fdfcf8" stroke="#dcd9cf"/>',
        f'  <rect x="10" y="10" width="{w - 20}" height="{h - 20}" rx="8" fill="url(#ex-dots)"/>',
        f'  <text x="24" y="30" font-family="{MONO_FONT}" font-size="10.0" font-weight="700" '
        f'fill="#495057" letter-spacing="0.06em">{escape(kicker)}</text>',
        f'  <text x="24" y="54" font-family="{EXCALIFONT}" font-size="20.0" font-weight="700" '
        f'fill="#1e1e1c">{escape(title)}</text>',
    ]
    exc_elements: list[dict[str, Any]] = []
    for s_lines, e_list in parts:
        svg_lines.extend(s_lines)
        exc_elements.extend(e_list)
    svg_lines.append("</svg>")

    scene = {
        "type": "excalidraw",
        "version": 2,
        "source": "https://github.com/ashum9/inherited-risk-multi-eco",
        "elements": exc_elements,
        "appState": {
            "viewBackgroundColor": "#fdfcf8",
            "gridSize": 20,
        },
        "files": {},
    }
    return "\n".join(svg_lines), scene


def _build_flow_01_post_dec14() -> tuple[str, dict[str, Any]]:
    """Excalidraw flow: Why deps.dev broke and how lockfiles + Syft + GUAC survive Dec 14."""
    w, h = 920, 410
    parts = [
        _rough_box(
            x=24,
            y=78,
            w=404,
            h=86,
            tone="red",
            title="Old Route: deps.dev Transitive API Only",
            lines=[
                "Stops new npm/PyPI/Cargo/Maven graphs Dec 14 (deps.dev#427)",
                "Cargo M=50: 24/50 errors (48%) + 14/14 dev-dep leaks (OSV 0/4 to 3/4)",
            ],
            badge="DEPRECATED DEC 14",
            dashed=True,
            seed="b1-old",
        ),
        _rough_box(
            x=472,
            y=78,
            w=424,
            h=86,
            tone="amber",
            title="Live GUAC v1.1.0 Blind Spots Without Guards",
            lines=[
                "CDX 1.7 rejected 0/1 while guacone exited 0; CDX 1.6 lost INDIRECT",
                "205/205 Scorecards stuck at 2026-08-24 (17/236 flips) + 13 git:// drops",
            ],
            badge="5 GUARDS ADDED",
            seed="b1-guacwarn",
        ),
        _rough_box(
            x=24,
            y=200,
            w=192,
            h=108,
            tone="slate",
            title="1. Native Lockfiles",
            lines=[
                "32 pinned roots (4 ecos)",
                "Cargo.lock & uv.lock",
                "package-lock & go.mod",
                "Runtime vs dev isolated",
            ],
            seed="b1-s1",
        ),
        _rough_box(
            x=246,
            y=200,
            w=204,
            h=108,
            tone="blue",
            title="2. Syft v1.57.2 SBOM",
            lines=[
                "Pinned CycloneDX 1.6",
                "Strips type=file wrappers",
                "anchore/syft#5706 fix",
                "(name, ver) set parity",
            ],
            badge="32 SBOMs",
            seed="b1-s2",
        ),
        _rough_box(
            x=480,
            y=200,
            w=198,
            h=108,
            tone="violet",
            title="3. GUAC + SQLite",
            lines=[
                "GUAC main (post-#3361)",
                "2-pass BFS cross-check",
                "Guards #116 & /tree/",
                "9-table SQLite warehouse",
            ],
            seed="b1-s3",
        ),
        _rough_box(
            x=708,
            y=200,
            w=188,
            h=108,
            tone="teal",
            title="4. Truth & Capacity",
            lines=[
                "Live canonical Scorecard",
                "Keeps -1 apart from 0..10",
                "CHAOSS CAF (291 repos)",
                "govulncheck + EPSS + KEV",
            ],
            seed="b1-s4",
        ),
        _rough_box(
            x=24,
            y=332,
            w=872,
            h=58,
            tone="green",
            title="5. Non-Shaming FAIR Outputs (CC BY 4.0 Dataset, Zero Blame Lists)",
            lines=[
                "[Optimistic Floor, Missing Ceiling] bounds + 4-Quadrant Support Cards + Live Vercel Explorer + 151/151 SHA-256 checks"
            ],
            badge="REPRODUCIBLE",
            seed="b1-out",
        ),
        _rough_arrow([(216, 254), (246, 254)], "b1-a1"),
        _rough_arrow([(450, 254), (480, 254)], "b1-a2"),
        _rough_arrow([(678, 254), (708, 254)], "b1-a3"),
        _rough_arrow([(460, 308), (460, 332)], "b1-a4", color="#2b8a3e"),
        _rough_arrow(
            [(684, 164), (580, 200)],
            "b1-a5",
            color="#d9480f",
            dashed=True,
            label="Guarded here",
            label_pos=(664, 182),
            pill_bg="#fff9db",
        ),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 01 · POST-DEC-14 ARCHITECTURE FOR WG-BEAR",
        title="Surviving the deps.dev Cutoff: Native Lockfiles, Syft Parity & Guarded GUAC",
        parts=parts,
    )


def _build_flow_02_upstream_prs() -> tuple[str, dict[str, Any]]:
    """Excalidraw flow: Two upstream Go PRs (Scorecard #5548 & Syft #5706) + 98-day lag."""
    w, h = 920, 400
    parts = [
        _rough_box(
            x=24,
            y=78,
            w=424,
            h=142,
            tone="blue",
            title="Finding 1: 85/87 (97.7%) Cargo Got Packaging: -1",
            lines=[
                "Crates like tokio-rs/axum and rust-lang/libc",
                "publish with release-plz/action, not cargo publish",
                "Opened ossf/scorecard#5548 + WithNot dry_run: false",
            ],
            badge="22/22 CI GREEN",
            seed="b2-sc",
        ),
        _rough_box(
            x=472,
            y=78,
            w=424,
            h=142,
            tone="green",
            title="Finding 2: Syft Phantom Duplicate Direct Edges",
            lines=[
                "Syft v1.57.2 stripped node_modules/ prefixes in lock v2/3",
                "Multi-version deps fanned into phantom edges",
                "Opened anchore/syft#5706: express 28->27, fastify 16->15",
            ],
            badge="UNIT TESTED",
            seed="b2-syft",
        ),
        _rough_box(
            x=24,
            y=248,
            w=274,
            h=124,
            tone="amber",
            title="Join Bug A: Case Sensitivity",
            lines=[
                "Lowercase slug query 404s",
                "6/12 uppercase repos hidden",
                "(5/6 of those were weak)",
                "Fix: GraphQL canonical casing",
            ],
            seed="b2-j1",
        ),
        _rough_box(
            x=322,
            y=248,
            w=276,
            h=124,
            tone="violet",
            title="Join Bug B: 98-Day Lag & -1",
            lines=[
                "GUAC Scorecards frozen 2026-08-24",
                "98-day median lag flipped 17/236",
                "Pinned version vs HEAD lag: 936d",
                "10/16 attested show Signed: -1/0",
            ],
            seed="b2-j2",
        ),
        _rough_box(
            x=622,
            y=248,
            w=274,
            h=124,
            tone="teal",
            title="Join Bug C: Graph & Vanity Gaps",
            lines=[
                "Single-pass CDX dropped 69.2%",
                "2-pass BFS recovers 594/594",
                "?go-get=1 mapped 25/30 Go vanity",
                "Lifted Go coverage to 90.5%",
            ],
            seed="b2-j3",
        ),
        _rough_arrow([(236, 220), (160, 248)], "b2-a1", color="#1864ab"),
        _rough_arrow([(460, 220), (460, 248)], "b2-a2", color="#5f3dc4"),
        _rough_arrow([(684, 220), (760, 248)], "b2-a3", color="#0b7285"),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 02 · FIXING TOOLING DISTORTIONS UPSTREAM FIRST",
        title="Why We Fixed Scorecard & Syft in Go Before Claiming Ecosystem Numbers",
        parts=parts,
    )


def _build_flow_03_support_router() -> tuple[str, dict[str, Any]]:
    """Excalidraw flow: Discovery-vs-meaning funnel and 4-quadrant non-shaming router."""
    w, h = 920, 415
    parts = [
        _rough_box(
            x=24,
            y=78,
            w=192,
            h=82,
            tone="slate",
            title="140 Public OSVs",
            lines=["All advisories across 32", "roots & 396 pkg versions"],
            seed="b3-o1",
        ),
        _rough_box(
            x=246,
            y=78,
            w=214,
            h=82,
            tone="blue",
            title="Go Symbol Reachability",
            lines=["13 / 101 (12.9%) Go dep", "advisories reachable"],
            badge="govulncheck",
            seed="b3-o2",
        ),
        _rough_box(
            x=490,
            y=78,
            w=198,
            h=82,
            tone="amber",
            title="Exploit Probability",
            lines=["6 advisories (4 CVEs)", "with FIRST EPSS >= 0.10"],
            seed="b3-o3",
        ),
        _rough_box(
            x=718,
            y=78,
            w=178,
            h=82,
            tone="red",
            title="Active Exploitation",
            lines=["Only 2 (1.4%) in KEV:", "CVE-2026-48710 & 44487"],
            badge="2 IN KEV",
            seed="b3-o4",
        ),
        _rough_box(
            x=24,
            y=188,
            w=872,
            h=52,
            tone="violet",
            title="126 Weak Inherited Repos (< 5.0 Scorecard) Evaluated Across 291 Repos with CHAOSS CAF",
            lines=[
                "109 / 126 (86.5%) sit at CAF <= 1 (dormant or solo human); only 1/291 (kjd/idna) passes all 3 CI verifiability gates"
            ],
            seed="b3-caf",
        ),
        _rough_box(
            x=24,
            y=270,
            w=206,
            h=124,
            tone="slate",
            title="43.7% (55) Dormant",
            lines=[
                "CAF = 0 or archived",
                "Action: upgrade or swap",
                "downstream dep version",
                "Do not file PRs upstream",
            ],
            seed="b3-q1",
        ),
        _rough_box(
            x=246,
            y=270,
            w=206,
            h=124,
            tone="amber",
            title="38.1% (48) Solo Human",
            lines=[
                "CAF = 1 active maintainer",
                "Action: stewardship &",
                "funding support",
                "Never blame-card spam",
            ],
            seed="b3-q2",
        ),
        _rough_box(
            x=468,
            y=270,
            w=206,
            h=124,
            tone="blue",
            title="4.8% (6) Tooling Gaps",
            lines=[
                "False low Scorecard due",
                "to release-plz / -1",
                "Action: upstream Go PR",
                "in Scorecard or Syft",
            ],
            seed="b3-q3",
        ),
        _rough_box(
            x=690,
            y=270,
            w=206,
            h=124,
            tone="green",
            title="13.5% (17) Ready Teams",
            lines=[
                "CAF >= 2 active core",
                "Action: scoped 1-PR CI",
                "hygiene help (SAST or",
                "Action SHA pinning)",
            ],
            badge="PR READY",
            seed="b3-q4",
        ),
        _rough_arrow([(216, 119), (246, 119)], "b3-a1"),
        _rough_arrow([(460, 119), (490, 119)], "b3-a2"),
        _rough_arrow([(688, 119), (718, 119)], "b3-a3"),
        _rough_arrow([(127, 240), (127, 270)], "b3-r1"),
        _rough_arrow([(349, 240), (349, 270)], "b3-r2"),
        _rough_arrow([(571, 240), (571, 270)], "b3-r3"),
        _rough_arrow([(793, 240), (793, 270)], "b3-r4"),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 03 · MEANING OVER NOISE + NON-SHAMING INTERVENTIONS",
        title="From Raw Advisories & Weak Scores to a Non-Shaming Support Router",
        parts=parts,
    )


def _build_flow_04_roadmap() -> tuple[str, dict[str, Any]]:
    """Excalidraw flow: 12-week co-mentee execution plan in ossf/inherited-supply-chain-risk."""
    w, h = 920, 325
    parts = [
        _rough_box(
            x=24,
            y=92,
            w=194,
            h=142,
            tone="slate",
            title="Weeks 1 to 4",
            lines=[
                "Agree sample (N=120 to 200+)",
                "Lock runtime vs dev scope",
                "Sign off 5 design choices",
                "Merge protocol & license PR",
            ],
            badge="Protocol Lock",
            seed="b4-w1",
        ),
        _rough_box(
            x=250,
            y=92,
            w=200,
            h=142,
            tone="blue",
            title="Weeks 5 & 6 (Midterm)",
            lines=[
                "Lockfile -> Syft (CDX 1.6)",
                "(name, ver) set parity (#115)",
                "Live canonical Scorecard (-1)",
                "?go-get=1 & freeze SHA-256",
            ],
            badge="Data Frozen",
            seed="b4-w2",
        ),
        _rough_box(
            x=482,
            y=92,
            w=200,
            h=142,
            tone="violet",
            title="Weeks 7 & 8",
            lines=[
                "Ingest into GUAC main (#3361)",
                "Guard #116 & git:// & /tree/",
                "Alias-deduped OSV join",
                "First Q1/Q2/Q3 [floor, ceil]",
            ],
            badge="GUAC + SQL",
            seed="b4-w3",
        ),
        _rough_box(
            x=714,
            y=92,
            w=182,
            h=142,
            tone="green",
            title="Weeks 9 to 12",
            lines=[
                "CHAOSS CAF + govulncheck",
                "Sensitivity (4..8, #38 LOO)",
                "2-wk courtesy notices first",
                "CC BY 4.0 + GUIDE.md + talk",
            ],
            badge="Final Report",
            seed="b4-w4",
        ),
        _rough_box(
            x=24,
            y=254,
            w=872,
            h=48,
            tone="amber",
            title="Co-Mentee Pair Workflow + Zero-API Replay + Public OSV Disclosure Discipline",
            lines=[
                "Both mentees cross-check GUAC GraphQL vs SQLite counts; zero LLM inference in measurement; private vendor alerts only if new bugs surface"
            ],
            seed="b4-note",
        ),
        _rough_arrow([(218, 163), (250, 163)], "b4-a1"),
        _rough_arrow([(450, 163), (482, 163)], "b4-a2"),
        _rough_arrow([(682, 163), (714, 163)], "b4-a3"),
        _rough_arrow([(460, 234), (460, 254)], "b4-a4", color="#d9480f", dashed=True),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 04 · 12-WEEK BEAR DELIVERY PLAN (JAN 18 TO APR 9, 2027)",
        title="Co-Mentee Execution Roadmap for ossf/inherited-supply-chain-risk",
        parts=parts,
    )


EXCALIDRAW_FLOWS: list[dict[str, Any]] = [
    {
        "id": "01-post-dec14-lockfile-pipeline",
        "title": "01 · Post-Dec-14 Lockfile, Syft & Guarded GUAC Pipeline",
        "summary": "Why deps.dev broke on Cargo (48% error, 14/14 dev leak) and how lockfiles, CDX 1.6 pinning, and SQLite keep the study reproducible.",
        "builder": _build_flow_01_post_dec14,
    },
    {
        "id": "02-tooling-bugs-to-upstream-prs",
        "title": "02 · Upstream Go PRs (scorecard#5548 & syft#5706) + Join Bugs",
        "summary": "Tracing Cargo Packaging: -1 to release-plz, Syft npm phantom edges to stripped node_modules, and 98-day/936-day lag bugs.",
        "builder": _build_flow_02_upstream_prs,
    },
    {
        "id": "03-discovery-to-non-shaming-support",
        "title": "03 · OSV -> KEV Funnel & Non-Shaming 4-Quadrant Support Router",
        "summary": "Separating 140 public OSVs down to 2 KEV advisories and routing 126 weak repos by CHAOSS CAF capacity instead of blame lists.",
        "builder": _build_flow_03_support_router,
    },
    {
        "id": "04-12week-bear-mentorship-roadmap",
        "title": "04 · 12-Week Execution Roadmap (Sample Lock to CC BY 4.0)",
        "summary": "Co-mentee execution plan from sample sign-off and (name, version) parity checks through GUAC main queries and final BEAR talk.",
        "builder": _build_flow_04_roadmap,
    },
]


def generate_excalidraw_flowcharts(out_dir: Path) -> list[dict[str, str]]:
    """Write deterministically generated `.svg` and `.excalidraw` files for BEAR."""
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: list[dict[str, str]] = []
    for spec in EXCALIDRAW_FLOWS:
        svg_text, scene = spec["builder"]()
        svg_path = out_dir / f"{spec['id']}.svg"
        ex_path = out_dir / f"{spec['id']}.excalidraw"
        svg_path.write_text(svg_text + "\n", encoding="utf-8")
        ex_path.write_text(
            json.dumps(scene, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        generated.append(
            {
                "id": spec["id"],
                "title": spec["title"],
                "summary": spec["summary"],
                "svg": f"excalidraw/{svg_path.name}",
                "excalidraw": f"excalidraw/{ex_path.name}",
            }
        )
    return generated
