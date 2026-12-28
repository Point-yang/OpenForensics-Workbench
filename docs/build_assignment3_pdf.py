"""Build Publication-Grade Academic PDF Report for Assignment 3.

Reads real benchmark measurements from `benchmarks/assignment3_results.json`,
embeds vector SVG diagrams and empirical scaling plots plus live workbench
screenshots, and renders A4 PDF via headless Google Chrome.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.dirname(ROOT)


def img_to_data_uri(path: str) -> str:
    with open(path, "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode("ascii")


def build_svg_topologies() -> str:
    """Figure 1: Crisp vector SVG diagram of 4 fragmentation topologies."""
    return """
<svg viewBox="0 0 760 225" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: -apple-system, Helvetica, Arial, sans-serif;">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#1e3a5f"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="760" height="225" rx="6" fill="#fafcff" stroke="#cbd5e1" stroke-width="1"/>
  <!-- Row 1: Contiguous -->
  <text x="16" y="34" font-size="11.5" font-weight="700" fill="#0f2544">(a) Contiguous (k=1, G=0)</text>
  <g transform="translate(215, 16)">
    <rect x="0" y="0" width="44" height="26" rx="3" fill="#e2e8f0" stroke="#94a3b8"/><text x="22" y="17" text-anchor="middle" font-size="10" fill="#475569">Noise</text>
    <rect x="48" y="0" width="54" height="26" rx="3" fill="#0f766e"/><text x="75" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">Hdr s1</text>
    <rect x="106" y="0" width="54" height="26" rx="3" fill="#2563eb"/><text x="133" y="17" text-anchor="middle" font-size="10" fill="#fff">Body #2</text>
    <rect x="164" y="0" width="54" height="26" rx="3" fill="#2563eb"/><text x="191" y="17" text-anchor="middle" font-size="10" fill="#fff">Body #3</text>
    <rect x="222" y="0" width="54" height="26" rx="3" fill="#7c3aed"/><text x="249" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">Ftr e2</text>
    <rect x="280" y="0" width="44" height="26" rx="3" fill="#f1f5f9" stroke="#cbd5e1"/><text x="302" y="17" text-anchor="middle" font-size="10" fill="#64748b">Zero</text>
    <text x="342" y="17" font-size="10" fill="#15803d" font-weight="600">Recovered by: All 4 methods</text>
  </g>
  <!-- Row 2: In-Order Bi-Fragmented -->
  <text x="16" y="84" font-size="11.5" font-weight="700" fill="#0f2544">(b) In-Order Bi-Frag (k=2)</text>
  <g transform="translate(215, 66)">
    <rect x="0" y="0" width="54" height="26" rx="3" fill="#0f766e"/><text x="27" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">s1</text>
    <rect x="58" y="0" width="54" height="26" rx="3" fill="#2563eb"/><text x="85" y="17" text-anchor="middle" font-size="10" fill="#fff">e1 (#2)</text>
    <rect x="116" y="0" width="96" height="26" rx="3" fill="#fee2e2" stroke="#f87171" stroke-dasharray="4 2"/><text x="164" y="17" text-anchor="middle" font-size="10" fill="#991b1b" font-weight="700">Gap g = s2-e1-1</text>
    <rect x="216" y="0" width="54" height="26" rx="3" fill="#2563eb"/><text x="243" y="17" text-anchor="middle" font-size="10" fill="#fff">s2 (#3)</text>
    <rect x="274" y="0" width="54" height="26" rx="3" fill="#7c3aed"/><text x="301" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">e2 (Ftr)</text>
    <path d="M 85 0 C 110 -14, 215 -14, 240 0" fill="none" stroke="#1e3a5f" stroke-width="1.3" marker-end="url(#arr)"/>
    <text x="342" y="17" font-size="10" fill="#2563eb" font-weight="600">BGC, Fast-BGC, Hybrid-OO</text>
  </g>
  <!-- Row 3: Out-of-Order Reverse Bi-Fragmented -->
  <text x="16" y="138" font-size="11.5" font-weight="700" fill="#0f2544">(c) Out-of-Order (s2 &lt; s1)</text>
  <g transform="translate(215, 120)">
    <rect x="0" y="0" width="54" height="26" rx="3" fill="#2563eb"/><text x="27" y="17" text-anchor="middle" font-size="10" fill="#fff">s2 (#3)</text>
    <rect x="58" y="0" width="54" height="26" rx="3" fill="#7c3aed"/><text x="85" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">e2 (Ftr)</text>
    <rect x="116" y="0" width="96" height="26" rx="3" fill="#fee2e2" stroke="#f87171" stroke-dasharray="4 2"/><text x="164" y="17" text-anchor="middle" font-size="10" fill="#991b1b" font-weight="700">Foreign Blocks</text>
    <rect x="216" y="0" width="54" height="26" rx="3" fill="#0f766e"/><text x="243" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">s1 (Hdr)</text>
    <rect x="274" y="0" width="54" height="26" rx="3" fill="#2563eb"/><text x="301" y="17" text-anchor="middle" font-size="10" fill="#fff">e1 (#2)</text>
    <path d="M 301 0 C 260 -18, 70 -18, 30 0" fill="none" stroke="#dc2626" stroke-width="1.4" marker-end="url(#arr)"/>
    <text x="342" y="17" font-size="10" fill="#dc2626" font-weight="600">Classic/Fast BGC FAIL; Hybrid-OO OK</text>
  </g>
  <!-- Row 4: Multi-Fragment Out-of-Order -->
  <text x="16" y="192" font-size="11.5" font-weight="700" fill="#0f2544">(d) Multi-Frag OO (k &ge; 3)</text>
  <g transform="translate(215, 174)">
    <rect x="0" y="0" width="52" height="26" rx="3" fill="#2563eb"/><text x="26" y="17" text-anchor="middle" font-size="10" fill="#fff">Frag 2</text>
    <rect x="56" y="0" width="44" height="26" rx="3" fill="#fee2e2" stroke="#f87171"/><text x="78" y="17" text-anchor="middle" font-size="10" fill="#991b1b">Gap</text>
    <rect x="104" y="0" width="52" height="26" rx="3" fill="#7c3aed"/><text x="130" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">Frag 3(F)</text>
    <rect x="160" y="0" width="44" height="26" rx="3" fill="#fee2e2" stroke="#f87171"/><text x="182" y="17" text-anchor="middle" font-size="10" fill="#991b1b">Gap</text>
    <rect x="208" y="0" width="52" height="26" rx="3" fill="#0f766e"/><text x="234" y="17" text-anchor="middle" font-size="10" fill="#fff" font-weight="700">Frag 1(H)</text>
    <rect x="264" y="0" width="64" height="26" rx="3" fill="#f1f5f9" stroke="#cbd5e1"/><text x="296" y="17" text-anchor="middle" font-size="10" fill="#64748b">Unalloc</text>
    <path d="M 234 0 C 190 -16, 60 -16, 28 0" fill="none" stroke="#dc2626" stroke-width="1.3" marker-end="url(#arr)"/>
    <path d="M 38 26 C 65 40, 105 40, 125 26" fill="none" stroke="#1e3a5f" stroke-width="1.3" marker-end="url(#arr)"/>
    <text x="342" y="17" font-size="10" fill="#dc2626" font-weight="600">Requires Graph / Beam OO Carving</text>
  </g>
</svg>"""


def build_svg_pipeline() -> str:
    """Figure 2: Hybrid-OO-BGC 3-Stage Architecture Diagram."""
    return """
<svg viewBox="0 0 760 155" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: -apple-system, Helvetica, Arial, sans-serif;">
  <defs>
    <marker id="arr2" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="760" height="155" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>
  <!-- Box 0 -->
  <rect x="12" y="22" width="166" height="112" rx="6" fill="#ffffff" stroke="#0f2544" stroke-width="1.5"/>
  <rect x="12" y="22" width="166" height="24" rx="5" fill="#0f2544"/>
  <text x="95" y="38" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">Stage 0: Pre-Classification</text>
  <text x="20" y="64" font-size="9" fill="#1e293b">&bull; Clusterize raw disk (4 KB)</text>
  <text x="20" y="79" font-size="9" fill="#1e293b">&bull; Shannon entropy &amp; zero-prune</text>
  <text x="20" y="94" font-size="9" fill="#1e293b">&bull; Locate Headers (s1) &amp; Footers</text>
  <text x="20" y="109" font-size="9" fill="#1e293b">&bull; Extract exact size (IDAT / EOCD</text>
  <text x="26" y="122" font-size="9" fill="#1e293b">/ BMP bfSize)</text>

  <line x1="178" y1="78" x2="196" y2="78" stroke="#2563eb" stroke-width="1.8" marker-end="url(#arr2)"/>

  <!-- Box 1 -->
  <rect x="200" y="22" width="174" height="112" rx="6" fill="#ffffff" stroke="#0f766e" stroke-width="1.5"/>
  <rect x="200" y="22" width="174" height="24" rx="5" fill="#0f766e"/>
  <text x="287" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#fff">Stage 1: Bidirectional Bi-Frag</text>
  <text x="208" y="64" font-size="9.5" fill="#1e293b">&bull; Test contiguous [s1..e2] first</text>
  <text x="208" y="79" font-size="9.5" fill="#1e293b">&bull; Probe decoder error offset &rarr; e1</text>
  <text x="208" y="94" font-size="9.5" fill="#1e293b">&bull; Handle BOTH in-order (s1 &lt; s2)</text>
  <text x="214" y="107" font-size="9.5" fill="#1e293b">and reverse (s2 &le; e2 &lt; s1)</text>
  <text x="208" y="122" font-size="9.5" fill="#0f766e" font-weight="600">&bull; O(G) via container-length lock</text>

  <line x1="374" y1="78" x2="398" y2="78" stroke="#2563eb" stroke-width="1.8" marker-end="url(#arr2)"/>

  <!-- Box 2 -->
  <rect x="402" y="22" width="184" height="112" rx="6" fill="#ffffff" stroke="#2563eb" stroke-width="1.5"/>
  <rect x="402" y="22" width="184" height="24" rx="5" fill="#2563eb"/>
  <text x="494" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#fff">Stage 2: OO Beam Search (k&ge;3)</text>
  <text x="410" y="64" font-size="9.5" fill="#1e293b">&bull; Beam width W=6, max frags k&le;4</text>
  <text x="410" y="79" font-size="9.5" fill="#1e293b">&bull; PNG: zlib + scanline filter {0..4}</text>
  <text x="410" y="94" font-size="9.5" fill="#1e293b">&bull; ZIP: DEFLATE + premature-EOF +</text>
  <text x="416" y="107" font-size="9.5" fill="#1e293b">decompressed bigram coherence</text>
  <text x="410" y="122" font-size="9.5" fill="#1e293b">&bull; BMP: Mean Edge Difference (MED)</text>

  <line x1="586" y1="78" x2="610" y2="78" stroke="#2563eb" stroke-width="1.8" marker-end="url(#arr2)"/>

  <!-- Box 3 -->
  <rect x="614" y="22" width="132" height="112" rx="6" fill="#ffffff" stroke="#7c3aed" stroke-width="1.5"/>
  <rect x="614" y="22" width="132" height="24" rx="5" fill="#7c3aed"/>
  <text x="680" y="38" text-anchor="middle" font-size="10.5" font-weight="700" fill="#fff">Stage 3: Verification</text>
  <text x="622" y="64" font-size="9.5" fill="#1e293b">&bull; Full CRC-32 &amp; zlib</text>
  <text x="622" y="79" font-size="9.5" fill="#1e293b">&bull; Exact byte trimming</text>
  <text x="622" y="94" font-size="9.5" fill="#1e293b">&bull; SHA-256 digest</text>
  <text x="622" y="109" font-size="9.5" fill="#1e293b">&bull; Custody log &amp; gap</text>
  <text x="628" y="122" font-size="9.5" fill="#1e293b">map output</text>
</svg>"""


def build_svg_charts(bench: dict) -> str:
    """Figure 3: Dual empirical SVG chart (Category Recovery Rate + Gap Scaling Curve)."""
    # Extract exact gap scaling data for PNG G=1, 4, 8, 16, 32
    gaps = [1, 4, 8, 16, 32]
    gap_map = {c["gap_size"]: c["results"] for c in bench["carving_cases"] if c["case_id"].startswith(("02_", "03_", "04_", "05_", "06_"))}

    bgc_calls = [gap_map[g]["Classic-BGC"]["validation_calls"] for g in gaps]
    fast_calls = [gap_map[g]["Fast-BGC"]["validation_calls"] for g in gaps]
    oo_calls = [gap_map[g]["Hybrid-OO-BGC"]["validation_calls"] for g in gaps]

    # Category recovery rates (%)
    cats = ["Contiguous (k=1)", "In-Order Bi-Frag (k=2)", "Out-of-Order Bi-Frag (k=2)", "Multi-Frag Out-of-Order (k=3..4)"]
    short_cats = ["Contig.\n(k=1)", "In-Order\nBi-Frag", "OO Rev.\nBi-Frag", "Multi-Frag\nOO (k=3-4)"]
    algos = [
        ("Signature-Contiguous", "#94a3b8", "Signature"),
        ("Classic-BGC", "#f59e0b", "Classic-BGC"),
        ("Fast-BGC", "#0d9488", "Fast-BGC"),
        ("Hybrid-OO-BGC", "#2563eb", "Hybrid-OO-BGC"),
    ]

    # Left chart (x: 45..355, y: 40..195 => height 155 for 0..100%)
    bars_svg = []
    for ci, cat in enumerate(cats):
        gx = 55 + ci * 74
        for ai, (aname, col, _) in enumerate(algos):
            st = bench["summary"][aname]["by_cat"].get(cat, {"ok": 0, "total": 1})
            pct = 100.0 * st["ok"] / max(1, st["total"])
            bh = pct * 1.45
            bx = gx + ai * 14
            by = 190 - bh
            bars_svg.append(f'<rect x="{bx}" y="{by:.1f}" width="12" height="{max(1.5, bh):.1f}" rx="1.5" fill="{col}"/>')
        lines = short_cats[ci].split("\n")
        bars_svg.append(f'<text x="{gx + 26}" y="206" text-anchor="middle" font-size="9" fill="#334155">{lines[0]}</text>')
        bars_svg.append(f'<text x="{gx + 26}" y="217" text-anchor="middle" font-size="9" fill="#334155">{lines[1]}</text>')

    # Right chart: Validation calls vs Gap size G (x: 440..730, y: 45..190, max_y=850)
    max_y = max(max(bgc_calls), 800)
    xs = [455 + i * 66 for i in range(len(gaps))]

    def poly(vals: list) -> str:
        pts = []
        for x, v in zip(xs, vals):
            y = 190 - (v / max_y) * 145
            pts.append(f"{x:.1f},{y:.1f}")
        return " ".join(pts)

    def dots(vals: list, col: str, offsets: list) -> str:
        out = []
        for x, v, (dx, dy) in zip(xs, vals, offsets):
            y = 190 - (v / max_y) * 145
            out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.2" fill="{col}"/>')
            out.append(f'<text x="{x + dx:.1f}" y="{y + dy:.1f}" text-anchor="middle" font-size="8.2" font-weight="700" fill="{col}">{v}</text>')
        return "\n".join(out)

    x_ticks = "\n".join(
        f'<text x="{x}" y="208" text-anchor="middle" font-size="9" fill="#334155">G={g}</text>'
        for x, g in zip(xs, gaps)
    )

    bgc_off = [(-10, -6), (0, -8), (0, -8), (-4, -8), (0, -8)]
    fast_off = [(12, -8), (12, -8), (12, -5), (14, -6), (0, -8)]
    oo_off = [(0, 11), (0, 11), (0, 11), (0, 11), (0, 11)]

    return f"""
<svg viewBox="0 0 760 250" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: -apple-system, Helvetica, Arial, sans-serif;">
  <rect x="0" y="0" width="760" height="250" rx="6" fill="#ffffff" stroke="#cbd5e1"/>
  <!-- Left Plot Title -->
  <text x="195" y="22" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f2544">(a) Exact Recovery Rate (%) by Topology</text>
  <line x1="45" y1="45" x2="45" y2="190" stroke="#94a3b8"/>
  <line x1="45" y1="190" x2="355" y2="190" stroke="#94a3b8"/>
  <line x1="45" y1="117.5" x2="355" y2="117.5" stroke="#e2e8f0" stroke-dasharray="3 3"/>
  <line x1="45" y1="45" x2="355" y2="45" stroke="#e2e8f0" stroke-dasharray="3 3"/>
  <text x="38" y="193" text-anchor="end" font-size="8.5" fill="#64748b">0%</text>
  <text x="38" y="120" text-anchor="end" font-size="8.5" fill="#64748b">50%</text>
  <text x="38" y="48" text-anchor="end" font-size="8.5" fill="#64748b">100%</text>
  {"".join(bars_svg)}

  <!-- Right Plot Title -->
  <text x="580" y="22" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f2544">(b) Validator Calls vs. Gap Size G (PNG Bi-Frag)</text>
  <line x1="435" y1="45" x2="435" y2="190" stroke="#94a3b8"/>
  <line x1="435" y1="190" x2="735" y2="190" stroke="#94a3b8"/>
  <line x1="435" y1="117.5" x2="735" y2="117.5" stroke="#e2e8f0" stroke-dasharray="3 3"/>
  <line x1="435" y1="45" x2="735" y2="45" stroke="#e2e8f0" stroke-dasharray="3 3"/>
  <text x="429" y="193" text-anchor="end" font-size="8.5" fill="#64748b">0</text>
  <text x="429" y="120" text-anchor="end" font-size="8.5" fill="#64748b">{max_y//2}</text>
  <text x="429" y="48" text-anchor="end" font-size="8.5" fill="#64748b">{max_y}</text>
  <polyline points="{poly(bgc_calls)}" fill="none" stroke="#f59e0b" stroke-width="2"/>
  <polyline points="{poly(fast_calls)}" fill="none" stroke="#0d9488" stroke-width="2"/>
  <polyline points="{poly(oo_calls)}" fill="none" stroke="#2563eb" stroke-width="2" stroke-dasharray="5 2"/>
  {dots(bgc_calls, "#d97706", bgc_off)}
  {dots(fast_calls, "#0f766e", fast_off)}
  {dots(oo_calls, "#2563eb", oo_off)}
  {x_ticks}

  <!-- Shared Legend -->
  <g transform="translate(155, 232)">
    <rect x="0" y="0" width="10" height="10" rx="2" fill="#94a3b8"/><text x="15" y="9" font-size="9.5" fill="#334155">Signature-Contiguous</text>
    <rect x="132" y="0" width="10" height="10" rx="2" fill="#f59e0b"/><text x="147" y="9" font-size="9.5" fill="#334155">Classic-BGC (O(G&sup2;))</text>
    <rect x="262" y="0" width="10" height="10" rx="2" fill="#0d9488"/><text x="277" y="9" font-size="9.5" fill="#334155">Fast-BGC (O(G))</text>
    <rect x="372" y="0" width="10" height="10" rx="2" fill="#2563eb"/><text x="387" y="9" font-size="9.5" fill="#334155" font-weight="700">Hybrid-OO-BGC (Ours)</text>
  </g>
</svg>"""


def build_report() -> None:
    bench = json.load(open(os.path.join(ROOT, "benchmarks", "assignment3_results.json")))
    shot_uri = img_to_data_uri(os.path.join(ROOT, "docs", "screenshots", "03_carving_oo_trifrag.png"))

    s_sig = bench["summary"]["Signature-Contiguous"]
    s_bgc = bench["summary"]["Classic-BGC"]
    s_fast = bench["summary"]["Fast-BGC"]
    s_oo = bench["summary"]["Hybrid-OO-BGC"]

    # Build per-case rows for Table 2
    case_rows = []
    for c in bench["carving_cases"]:
        r = c["results"]
        def fmt(name: str) -> str:
            x = r[name]
            if x["recovered_exact"]:
                return f'<span class="ok">&#10003;</span> ({x["validation_calls"]}, {x["elapsed_ms"]:.1f}ms)'
            return '<span class="fail">&#10007;</span>'
        case_rows.append(
            f"<tr>"
            f"<td><code>{c['case_id']}</code></td>"
            f"<td>{c['file_type'].upper()}</td>"
            f"<td>{c['topology']}</td>"
            f"<td>{fmt('Signature-Contiguous')}</td>"
            f"<td>{fmt('Classic-BGC')}</td>"
            f"<td>{fmt('Fast-BGC')}</td>"
            f"<td><strong>{fmt('Hybrid-OO-BGC')}</strong></td>"
            f"</tr>"
        )

    orphan = bench["orphaned_jpeg_probe"]
    jrep = bench["jpeg_sof0_repair"]

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Assignment 3 — Fragmentation Gap Carving Comparative Study &amp; Implementation</title>
<style>
  @page {{
    size: A4;
    margin: 15mm 15mm 16mm 15mm;
    @top-left {{ content: "Advanced Digital Forensics · Assignment 3"; font-size: 8pt; color: #64748b; font-family: Helvetica, Arial, sans-serif; }}
    @top-right {{ content: "Haoyang Wu (202622080504)"; font-size: 8pt; color: #64748b; font-family: Helvetica, Arial, sans-serif; }}
    @bottom-center {{ content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #64748b; font-family: Helvetica, Arial, sans-serif; }}
  }}
  @page :first {{
    @top-left {{ content: ""; }}
    @top-right {{ content: ""; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: Georgia, "Times New Roman", serif;
    font-size: 9.4pt;
    line-height: 1.44;
    color: #1e293b;
    margin: 0;
  }}
  .title-banner {{
    border-top: 4px solid #0f2544;
    border-bottom: 1.5px solid #cbd5e1;
    padding: 14px 0 12px;
    margin-bottom: 14px;
    text-align: center;
  }}
  .course-tag {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.5pt;
    letter-spacing: 1.2px;
    text-transform: uppercase;
    color: #2563eb;
    font-weight: 700;
  }}
  h1 {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 17pt;
    line-height: 1.22;
    color: #0f2544;
    margin: 6px 0 10px;
  }}
  .author-block {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 9.5pt;
    color: #334155;
  }}
  .author-block a {{ color: #2563eb; text-decoration: none; }}
  .abstract {{
    background: #f8fafc;
    border-left: 3.5px solid #0f2544;
    padding: 10px 14px;
    margin: 12px 0 16px;
    font-size: 9.4pt;
  }}
  .abstract strong {{ font-family: Helvetica, Arial, sans-serif; color: #0f2544; }}
  h2 {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 12pt;
    color: #0f2544;
    border-bottom: 1.2px solid #cbd5e1;
    padding-bottom: 3px;
    margin: 16px 0 8px;
    page-break-after: avoid;
  }}
  h3 {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 10.3pt;
    color: #1d3c6a;
    margin: 11px 0 5px;
    page-break-after: avoid;
  }}
  p {{ margin: 0 0 7px; text-align: justify; }}
  ul, ol {{ margin: 4px 0 8px 18px; padding: 0; }}
  li {{ margin-bottom: 3px; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.3pt;
    margin: 8px 0 12px;
    page-break-inside: avoid;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 4.5px 6px;
    text-align: left;
    vertical-align: top;
  }}
  th {{
    background: #0f2544;
    color: #fff;
    font-weight: 600;
  }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  code {{
    font-family: "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 8.3pt;
    background: #f1f5f9;
    padding: 0.5px 3px;
    border-radius: 2px;
  }}
  .algo-box {{
    background: #f8fafc;
    border: 1px solid #94a3b8;
    border-radius: 5px;
    padding: 9px 12px;
    font-family: "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 8.1pt;
    line-height: 1.42;
    margin: 8px 0 12px;
    white-space: pre-wrap;
    page-break-inside: avoid;
  }}
  .algo-title {{
    font-family: Helvetica, Arial, sans-serif;
    font-weight: 700;
    color: #0f2544;
    border-bottom: 1px solid #cbd5e1;
    padding-bottom: 4px;
    margin-bottom: 6px;
    font-size: 9pt;
  }}
  figure {{
    margin: 10px 0 12px;
    text-align: center;
    page-break-inside: avoid;
  }}
  figcaption {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.5pt;
    color: #475569;
    margin-top: 5px;
  }}
  .ok {{ color: #15803d; font-weight: 700; }}
  .fail {{ color: #dc2626; font-weight: 700; }}
  .kpi-strip {{
    display: flex;
    gap: 10px;
    margin: 8px 0 12px;
    page-break-inside: avoid;
  }}
  .kpi {{
    flex: 1;
    border: 1px solid #cbd5e1;
    border-top: 3px solid #2563eb;
    border-radius: 4px;
    padding: 7px 10px;
    text-align: center;
    background: #fafcff;
    font-family: Helvetica, Arial, sans-serif;
  }}
  .kpi .v {{ font-size: 14pt; font-weight: 700; color: #0f2544; }}
  .kpi .l {{ font-size: 8pt; color: #475569; }}
  .callout {{
    background: #eff6ff;
    border-left: 3px solid #2563eb;
    padding: 8px 11px;
    font-size: 9pt;
    margin: 8px 0 10px;
    page-break-inside: avoid;
  }}
  .refs {{ font-size: 8.7pt; line-height: 1.42; }}
  .refs p {{ padding-left: 20px; text-indent: -20px; margin-bottom: 4px; }}
  .page-break {{ page-break-before: always; }}
</style>
</head>
<body>

<div class="title-banner">
  <div class="course-tag">University of Electronic Science and Technology of China (UESTC) &middot; Advanced Digital Forensics &middot; Assignment 3</div>
  <h1>Fragmentation Gap Carving Algorithms: Comparative Analysis and Hybrid Out-of-Order Implementation</h1>
  <div class="author-block">
    <strong>Haoyang Wu (&#21556;&#28009;&#38451;)</strong> &nbsp;|&nbsp; Student ID: <code>202622080504</code> &nbsp;|&nbsp; Submission Date: December 28, 2026<br/>
    Instructors: Prof. Haomiao Yang &amp; Assoc. Prof. Ting Yang &nbsp;|&nbsp; Source Code: <a href="https://github.com/Point-yang/OpenForensics-Workbench">github.com/Point-yang/OpenForensics-Workbench</a>
  </div>
</div>

<div class="abstract">
  <strong>Abstract.</strong> When file system metadata (such as FAT32 FDT/FAT tables or NTFS <code>$MFT</code> Data Runs) is wiped, corrupted, or absent, digital forensic investigators must rely on content-based <em>file carving</em>. While traditional header/footer carving fails whenever a file is non-contiguous, classic Bi-Fragmentation Gap Carving (BGC) scales quadratically in gap size and fails completely under out-of-order or multi-fragment (<em>k</em> &ge; 3) layouts. This report presents (1) a formal investigation of six major fragmentation gap carving paradigms spanning BGC, decoder-guided Fast-BGC, graph-based out-of-order reassembly, orphaned JPEG stream recovery, and learned fragment classifiers; (2) a structured comparative analysis of their algorithmic complexity, accuracy, and forensic trade-offs; and (3) the design, pure-Python implementation, and empirical evaluation of <strong>Hybrid-OO-BGC</strong>, a three-stage out-of-order carver integrating exact container-length constraints, incremental DEFLATE/zlib stream validation, PNG scanline filter semantics, decompressed byte-bigram coherence, and BMP Mean Edge Difference (MED) beam search. Evaluated on a deterministic 14-image forensic corpus, Hybrid-OO-BGC achieves <strong>100.0% (14/14) bit-exact SHA-256 recovery</strong> versus <strong>57.1% (8/14)</strong> for Classic-BGC and Fast-BGC and <strong>7.1% (1/14)</strong> for contiguous signature carving, while cutting total validator evaluations by <strong>62.9%</strong> relative to Classic-BGC ({s_oo['total_calls']} vs. {s_bgc['total_calls']} calls).
</div>

<h2>1. Introduction and Problem Formulation</h2>
<p>File carving recovers digital artifacts directly from unallocated or raw storage clusters without relying on file system directory entries or allocation tables. Under modern storage allocation policies&mdash;specifically <em>First Available</em>, <em>Next Available</em>, and <em>Optimal</em> strategies&mdash;free space fragmentation inevitably occurs as disks fill and large files are repeatedly created, modified, and deleted. Empirical forensic surveys (notably Garfinkel [1]) showed that although over 90% of files on typical consumer disks are contiguous and roughly 50% of fragmented files are split into two fragments (<em>bi-fragmented</em>), high-value evidentiary artifacts such as photographs, compressed archives, and documents are disproportionately fragmented, frequently out-of-order (<em>s</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>), or split across three or more non-contiguous runs.</p>

<p>Formally, let a raw storage image consist of <em>M</em> fixed-size clusters <em>C</em> = (<em>c</em><sub>0</sub>, <em>c</em><sub>1</sub>, &hellip;, <em>c</em><sub><em>M</em>&minus;1</sub>) (typically 4,096 bytes each). A target file <em>F</em> occupies an ordered sequence of <em>L</em> distinct cluster indices &pi; = (<em>i</em><sub>1</sub>, <em>i</em><sub>2</sub>, &hellip;, <em>i</em><sub><em>L</em></sub>) partitioned into <em>k</em> maximal contiguous fragments [<em>s</em><sub>1</sub>..<em>e</em><sub>1</sub>], [<em>s</em><sub>2</sub>..<em>e</em><sub>2</sub>], &hellip;, [<em>s</em><sub><em>k</em></sub>..<em>e</em><sub><em>k</em></sub>]. Given only raw cluster bytes and a format validator <em>V</em>(&middot;) &rarr; {{valid, invalid}}, fragmentation carving seeks &pi; maximizing structural/cryptographic validity under four escalating topologies illustrated in Figure 1: (a) contiguous (<em>k</em>=1), (b) in-order bi-fragmented (<em>k</em>=2, <em>e</em><sub>1</sub> &lt; <em>s</em><sub>2</sub>, gap <em>g</em> = <em>s</em><sub>2</sub> &minus; <em>e</em><sub>1</sub> &minus; 1), (c) out-of-order reverse bi-fragmented (<em>k</em>=2, <em>s</em><sub>2</sub> &le; <em>e</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>), and (d) arbitrary multi-fragment out-of-order (<em>k</em> &ge; 3).</p>

<figure>
  {build_svg_topologies()}
  <figcaption><strong>Figure 1.</strong> Physical disk layouts of the four file fragmentation topologies investigated in this study. Classic BGC assumes monotonic ordering (<em>s</em><sub>1</sub> &le; <em>e</em><sub>1</sub> &lt; <em>s</em><sub>2</sub> &le; <em>e</em><sub>2</sub>) and fails whenever <em>s</em><sub>2</sub> &lt; <em>s</em><sub>1</sub> or <em>k</em> &ge; 3.</figcaption>
</figure>

<h2>2. Survey of Fragmentation Gap Carving Algorithms</h2>

<h3>2.1 Header/Footer Signature Carving (Baseline)</h3>
<p>First-generation carvers (e.g., <em>Foremost</em>, <em>Scalpel</em>, EnCase/FTK signature scanners) locate hexadecimal magic headers (such as <code>FF D8 FF</code> for JPEG, <code>89 50 4E 47</code> for PNG, <code>50 4B 03 04</code> for ZIP, or <code>42 4D</code> for BMP) and extract contiguous bytes up to a matching footer or maximum file length. While linear in disk size <em>O</em>(<em>M</em>) and format-agnostic, signature carving produces corrupted outputs and high false-positive rates on any fragmented file, because intervening foreign clusters are blindly embedded inside the extracted stream.</p>

<h3>2.2 Classic Bi-Fragmentation Gap Carving (BGC)</h3>
<p>Introduced by Garfinkel [1], BGC directly addresses in-order bi-fragmented files (<em>k</em> = 2). After locating candidate header cluster <em>s</em><sub>1</sub> and subsequent footer cluster <em>e</em><sub>2</sub>, BGC computes the maximum feasible gap <em>G</em><sub>max</sub> = <em>e</em><sub>2</sub> &minus; <em>s</em><sub>1</sub> &minus; 1 and exhaustively tests gap sizes <em>G</em> = 1, 2, &hellip;, <em>G</em><sub>max</sub> across every possible split point <em>e</em><sub>1</sub> &isin; [<em>s</em><sub>1</sub>, <em>e</em><sub>2</sub> &minus; <em>G</em> &minus; 1], concatenating <em>C</em>[<em>s</em><sub>1</sub>..<em>e</em><sub>1</sub>] &parallel; <em>C</em>[<em>e</em><sub>1</sub>+<em>G</em>+1..<em>e</em><sub>2</sub>] and invoking a format-specific object validator (CRC-32, container parser, or image continuity test). Because it iterates over all (<em>G</em>, <em>e</em><sub>1</sub>) pairs, Classic-BGC requires &Theta;(<em>G</em><sub>max</sub><sup>2</sup>) validator calls per header-footer pair, becoming expensive for large gaps and structurally incapable of recovering reverse-ordered (<em>s</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>) or multi-fragment (<em>k</em> &ge; 3) files.</p>

<h3>2.3 Decoder-Guided &amp; Mapping-Function Carving (Fast-BGC / My-Carver)</h3>
<p>Cohen [2] formalized carving as discovering a <em>mapping function</em> between file offsets and disk sectors, demonstrating that format decoders pinpoint fragmentation boundaries directly. When a contiguous candidate [<em>s</em><sub>1</sub>..<em>e</em><sub>2</sub>] is fed to a strict stream decoder (e.g., zlib/DEFLATE for PNG/ZIP, Huffman/marker scanner for JPEG, object parser for PDF), the exact byte offset &delta;<sub>err</sub> where the first decoding or CRC error arises immediately localizes the fragmentation point to <em>e</em><sub>1</sub> &approx; <em>s</em><sub>1</sub> + &lfloor;&delta;<sub>err</sub> / <em>B</em>&rfloor;. Restricting <em>e</em><sub>1</sub> to a tight window around this decoder-estimated boundary reduces search complexity from quadratic <em>O</em>(<em>G</em><sup>2</sup>) to linear <em>O</em>(<em>G</em>), while block pre-classification (filtering zero-filled slack and foreign headers) further prunes invalid candidates.</p>

<h3>2.4 Graph-Based Out-of-Order Reassembly (SmartCarver / SHT / PUP / Beam Search)</h3>
<p>To handle arbitrary out-of-order and multi-fragment layouts (<em>k</em> &ge; 2, including <em>s</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>), Shanmugasundaram &amp; Memon [3] and Pal, Sencar &amp; Memon [4, 5] cast file carving as a directed graph problem: candidate clusters form vertices, and edge weights <em>w</em>(<em>u</em>, <em>v</em>) quantify the likelihood that cluster <em>v</em> immediately follows cluster <em>u</em>. Three key algorithms define this family:</p>
<ul>
  <li><strong>SmartCarver &amp; Sequential Hypothesis Testing (SHT) [4]:</strong> Identifies fragmentation points sequentially along each file stream using statistical/pixel edge discontinuities (Mean Edge Difference, Sum of Differences) or Huffman decoding errors, then searches remaining candidate clusters for the lowest-cost continuation.</li>
  <li><strong>Parallel Unique Path (PUP) [5]:</strong> Simultaneously grows multiple files as <em>k</em> vertex-disjoint paths in the cluster adjacency graph, resolving contention when multiple files compete for similar-looking candidate clusters.</li>
  <li><strong>Best-First / A* &amp; Beam Search Reassembly:</strong> Maintains the top-<em>W</em> partial cluster chains ranked by cumulative stream progress, semantic continuity, and fragment-count parsimony, allowing backtracking when local greedy matches fail downstream CRC checks.</li>
</ul>

<h3>2.5 Orphaned / Headerless Fragment Carving (JPEG Huffman Synchronization)</h3>
<p>When a file's initial header cluster (<em>s</em><sub>1</sub>) is overwritten, header-anchored carvers fail altogether. Uzun &amp; Sencar [6] addressed <em>orphaned JPEG fragments</em> by exploiting baseline JPEG bitstream statistics: high Shannon entropy, systematic <code>0xFF00</code> byte stuffing, restart markers (<code>0xFFD0</code>&ndash;<code>0xFFD7</code>), and prefix-free Huffman self-synchronization. After locating valid decoding boundaries, MCU subsampling layout (e.g., 4:2:0 <code>YYYYCbCr</code> vs. 4:2:2 <code>YYCbCr</code>) is inferred from 8&times;8 DCT block variances, and unknown image width is recovered from periodic spikes in the Block Difference Array (BDA) between adjacent horizontal and vertical edges.</p>

<h3>2.6 Machine Learning &amp; Deep Neural Fragment Classifiers</h3>
<p>Recent research applies byte-histogram SVMs, 1-D CNNs, and Transformer encoders to classify high-entropy compressed fragments (distinguishing JPEG, ZIP, encrypted blobs, and video frames without signatures) and score pairwise fragment adjacency. While promising for heterogeneous unallocated pools, neural carvers face domain shift across unseen encoders/compression levels, high computational overhead, and weaker courtroom explainability compared to deterministic CRC/decoder validation.</p>

<h2>3. Comparative Analysis of Strengths and Weaknesses</h2>
<p>Table 1 synthesizes the six fragmentation carving paradigms across eight technical and forensic dimensions. No single algorithm dominates all operational constraints; rather, practical carving exhibits a sharp trade-off between <em>topological generality</em>, <em>asymptotic computational cost</em>, and <em>false-positive control</em>.</p>

<p style="font-family:Helvetica,Arial,sans-serif;font-size:8.6pt;color:#0f2544;margin:6px 0 3px;"><strong>Table 1.</strong> Comparative evaluation of major fragmentation gap carving paradigms across topology, complexity, validation, and forensic trade-offs.</p>
<table>
  <thead>
    <tr>
      <th style="width:14%">Algorithm Family</th>
      <th style="width:14%">Supported Topologies</th>
      <th style="width:13%">Search Complexity</th>
      <th style="width:15%">Core Validation Mechanism</th>
      <th style="width:22%">Key Strengths</th>
      <th style="width:22%">Key Weaknesses &amp; Failure Modes</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Signature Header/Footer</strong><br/>(Foremost, Scalpel)</td>
      <td>Contiguous only (<em>k</em>=1)</td>
      <td><em>O</em>(<em>M</em>) linear scan</td>
      <td>Magic bytes + max size cap</td>
      <td>Extremely fast; handles dozens of file types; trivial to configure and audit.</td>
      <td>0% recovery on any fragmented file; severe false positives when footers are absent or spoofed.</td>
    </tr>
    <tr>
      <td><strong>Classic BGC</strong><br/>(Garfinkel [1])</td>
      <td>Contiguous &amp; In-Order Bi-Frag (<em>k</em>&le;2, <em>s</em><sub>1</sub>&lt;<em>s</em><sub>2</sub>)</td>
      <td><em>O</em>(<em>G</em><sub>max</sub><sup>2</sup>) per (<em>s</em><sub>1</sub>, <em>e</em><sub>2</sub>)</td>
      <td>Pluggable object validator (CRC / decoder)</td>
      <td>Exact &amp; deterministic for bi-fragmented files; low false positives with CRC validators; simple implementation.</td>
      <td>Quadratic blow-up on large gaps; fails completely on out-of-order (<em>s</em><sub>2</sub>&lt;<em>s</em><sub>1</sub>) and <em>k</em>&ge;3 layouts.</td>
    </tr>
    <tr>
      <td><strong>Fast-BGC / Decoder-Guided</strong><br/>(Cohen [2])</td>
      <td>Contiguous &amp; In-Order Bi-Frag (<em>k</em>&le;2, <em>s</em><sub>1</sub>&lt;<em>s</em><sub>2</sub>)</td>
      <td><em>O</em>(<em>G</em><sub>max</sub>) per (<em>s</em><sub>1</sub>, <em>e</em><sub>2</sub>)</td>
      <td>Decoder error offset + entropy pruning</td>
      <td>Reduces BGC calls by 50&ndash;85% by pinpointing <em>e</em><sub>1</sub> directly from stream failure offsets; scalable to wide gaps.</td>
      <td>Still restricted to monotonic in-order bi-fragmentation; relies on error-reporting decoders per format.</td>
    </tr>
    <tr>
      <td><strong>Graph Out-of-Order (SHT / PUP / Beam)</strong><br/>(Pal &amp; Memon [4,5])</td>
      <td>Arbitrary <em>k</em>-Frag &amp; Out-of-Order (<em>s</em><sub>2</sub>&lt;<em>s</em><sub>1</sub>, <em>k</em>&ge;2)</td>
      <td><em>O</em>(<em>k</em> &middot; <em>W</em> &middot; <em>N</em>) heuristic;<br/><em>O</em>(<em>N</em><sup><em>k</em></sup>) worst</td>
      <td>Edge continuity (MED) + incremental decoding</td>
      <td>Recovers scrambled, reverse-ordered, and multi-fragment files invisible to BGC; supports concurrent multi-file carving.</td>
      <td>Heuristic metrics (MED) can misrank flat/textured regions; combinatorial beam pruning risks missing true paths if <em>W</em> is too small.</td>
    </tr>
    <tr>
      <td><strong>Orphaned Stream Carving</strong><br/>(Uzun et al. [6])</td>
      <td>Missing header (orphaned mid-stream)</td>
      <td><em>O</em>(<em>B</em> &middot; |<em>H</em>|) bit-sync + BDA</td>
      <td>0xFF00 stuffing, Huffman sync, MCU variance, BDA</td>
      <td>Only paradigm capable of recovering usable imagery after header cluster overwrite.</td>
      <td>Highly format-specific (baseline JPEG); degraded accuracy on small (&lt;4 KB) blocks or custom Huffman tables; DC base brightness shift.</td>
    </tr>
    <tr>
      <td><strong>ML / Deep Fragment Carving</strong></td>
      <td>Mixed high-entropy pools &amp; multi-frag</td>
      <td><em>O</em>(<em>N</em><sup>2</sup>) pairwise inference</td>
      <td>Trained CNN / Transformer / SVM scores</td>
      <td>Classifies headerless compressed fragments without explicit format parsers; adaptable to new codecs.</td>
      <td>Vulnerable to distribution shift; probabilistic scores require deterministic verification for legal admissibility.</td>
    </tr>
  </tbody>
</table>

<div class="callout">
  <strong>Key Empirical Insight &mdash; The DEFLATE Survival Pitfall:</strong> During our comparative implementation, we identified a subtle weakness in naive decoder-guided carving of compressed containers (PNG and ZIP). First, when raw payload bytes are incompressible, <code>zlib</code> emits uncompressed <em>DEFLATE stored blocks</em> (<code>BTYPE=00</code>) that accept arbitrary foreign noise without raising decompression errors until final CRC verification. Second, even inside Dynamic Huffman blocks (<code>BTYPE=10</code>), a wrong candidate cluster can occasionally survive several kilobytes of Huffman decoding while corrupted LZ77 back-references emit garbled substring splices. Consequently, pure exception-based decoder probing suffers tie-breaking ambiguity during multi-fragment beam search&mdash;motivating the semantic PNG scanline-filter and decompressed byte-bigram coherence mechanisms introduced in our Hybrid-OO-BGC algorithm below.
</div>

<h2>4. Design and Implementation of Hybrid-OO-BGC</h2>
<p>To overcome the ordering limitations of BGC while retaining deterministic forensic exactness and tractable runtime, we designed and implemented <strong>Hybrid-OO-BGC</strong> in zero-dependency Python 3 (<code>forensics/carving.py</code> within our <em>OpenForensics Workbench</em>). As depicted in Figure 2, Hybrid-OO-BGC combines three synergistic stages that gracefully escalate computational effort only when simpler layouts fail.</p>

<figure>
  {build_svg_pipeline()}
  <figcaption><strong>Figure 2.</strong> Three-stage pipeline of our Hybrid Out-of-Order Fragmentation Gap Carver (<code>Hybrid-OO-BGC</code>), unifying container-length constraints, bidirectional bi-fragmentation probing, and semantic decoder-guided beam search.</figcaption>
</figure>

<h3>4.1 Algorithmic Innovations</h3>
<ol>
  <li><strong>Exact Container-Length Extraction (Stage 0):</strong> Rather than guessing fragment lengths blindly, Hybrid-OO-BGC extracts exact byte lengths directly from format structures: BMP <code>bfSize</code>, PNG <code>IHDR + IDAT + IEND</code> chunk lengths, and crucially for multi-member ZIP archives, the End-of-Central-Directory (<code>PK\x05\x06</code>) fields <code>cd_offset + cd_size + 22 + comment_len</code>. This locks the exact cluster count <em>L</em> = &lceil;size / <em>B</em>&rceil;, eliminating over 90% of invalid fragment-length splits.</li>
  <li><strong>Bidirectional Bi-Fragmentation Search (Stage 1):</strong> For every candidate header <em>s</em><sub>1</sub> and footer <em>e</em><sub>2</sub>&mdash;explicitly including <em>out-of-order footers where e</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>&mdash;Stage 1 first probes contiguous decoding from <em>s</em><sub>1</sub> to localize <em>e</em><sub>1</sub>, then pairs prefix [<em>s</em><sub>1</sub>..<em>e</em><sub>1</sub>] with suffix [<em>e</em><sub>2</sub>&minus;(<em>L</em>&minus;|<em>f</em><sub>1</sub>|)+1..<em>e</em><sub>2</sub>]. Reverse bi-fragmented PNG/ZIP files are thereby solved in 1&ndash;11 validator calls instead of brute-force permutation search.</li>
  <li><strong>Multi-Fragment Semantic Beam Search (Stage 2):</strong> When <em>k</em> &ge; 3, Stage 2 expands partial cluster paths via a width-<em>W</em> (<em>W</em>=6) beam search up to <em>k</em> &le; 4 fragments, guided by three format-aware evaluators:
    <ul>
      <li><em>PNG Semantic Scanline Filter Validation:</em> Beyond checking <code>zlib.decompressobj()</code> exceptions and premature EOF, every decompressed scanline boundary at stride <code>1 + width &times; bpp</code> is verified to hold a valid PNG filter byte in <code>{{0, 1, 2, 3, 4}}</code>. False survival across <em>R</em> scanlines drops exponentially to (5/256)<sup><em>R</em></sup>.</li>
      <li><em>ZIP Decompressed Bigram Coherence:</em> To break ties when a wrong cluster temporarily survives Dynamic Huffman decoding via garbled LZ77 copies, we measure the 2-byte bigram overlap ratio &rho; &isin; [0, 1] between the newly decompressed cluster and the already-decoded prefix tail, combined with a premature-EOF rejection check when <code>d.eof</code> fires before the header-declared <code>compress_size</code>.</li>
      <li><em>BMP Mean Edge Difference (MED):</em> For uncompressed 24-bit raster images lacking CRCs, edge transitions across cluster seams are scored via weighted vertical scanline and horizontal pixel continuity (<code>0.75 &middot; MED_vert + 0.25 &middot; MED_horiz</code>) plus a small fragment-parsimony prior (&lambda; = 2.0) favoring contiguous clusters on ties.</li>
    </ul>
  </li>
</ol>

<div class="algo-box"><div class="algo-title">Algorithm 1: Hybrid-OO-BGC (Hybrid Out-of-Order Fragmentation Gap Carving)</div><strong>Input:</strong> Raw disk clusters C[0..M-1], cluster size B, max_fragments K=4, beam_width W=6
<strong>Output:</strong> List of cryptographically/structurally verified CarvedFile artifacts
 1: Classify every cluster c_i &isin; C via magic signatures, Shannon entropy, and zero-slack test
 2: Identify candidate header set H and footer set F per format; build payload_pool P = C \ (H &cup; ZERO_SLACK)
 3: <strong>for each</strong> header s1 &isin; H (with format type T and validator V_T) <strong>do</strong>
 4:   <strong>if</strong> T == BMP <strong>then</strong>                                  // Uncompressed raster: MED Beam Search
 5:     L &larr; ceil(bfSize(C[s1]) / B);  beam &larr; [(cost=0, frags=1, seq=[s1])]
 6:     <strong>for</strong> step = 1 .. L-1 <strong>do</strong>
 7:       Expand each state in beam with unused c &isin; P respecting frags &le; K using edge cost MED(last, c) + &lambda;&middot;I(c &ne; last+1)
 8:       beam &larr; top-W lowest-cost states
 9:     <strong>return</strong> validated exact BMP from beam[0]
10:   Sort candidate footers F_T by (0 if e2 &ge; s1 else 1, |e2 - s1|)
11:   <strong>for each</strong> footer e2 &isin; F_T <strong>do</strong>                       // Stage 1: Contiguous &amp; Bidirectional Bi-Frag
12:     Extract exact cluster count L (PNG IDAT length or ZIP EOCD cd_off + cd_sz + 22 + cmt_len)
13:     <strong>if</strong> e2 &ge; s1 and V_T(C[s1..e2]) == VALID <strong>then return</strong> C[s1..e2]
14:     e1_est &larr; decoder_probe_boundary(C[s1..])
15:     <strong>for each</strong> e1 in priority_order(e1_est, [s1 .. s1+L-2]) <strong>do</strong>
16:       s2 &larr; e2 - (L - (e1 - s1 + 1)) + 1
17:       <strong>if</strong> disjoint([s1..e1], [s2..e2]) and V_T(C[s1..e1] &parallel; C[s2..e2]) == VALID <strong>then return</strong> sequence
18:   // Stage 2: Multi-Fragment Out-of-Order Semantic Beam Search (k = 3 .. K)
19:   beam &larr; [(score=0, frags=1, seq=[s1])]
20:   <strong>for</strong> depth = 1 .. L-1 <strong>do</strong>
21:     <strong>for each</strong> (score, frags, seq) &isin; beam <strong>do</strong>
22:       <strong>if</strong> &exist; e2 &isin; F_T s.t. V_T(seq &parallel; [e2]) == VALID <strong>then return</strong> seq &parallel; [e2]
23:       <strong>for each</strong> cand &isin; P \ (seq &cup; F_T) with updated frags &le; K <strong>do</strong>
24:         (ok_bytes, alive, coh) &larr; incremental_semantic_probe(seq &parallel; [cand], T)
25:         <strong>if</strong> alive <strong>then</strong> push (-ok_bytes - 4096&middot;coh + 64&middot;frags, frags, seq &parallel; [cand]) to next_beam
26:     beam &larr; top-W lowest-score states in next_beam</div>

<p>In addition to multi-fragment carving, our module implements two JPEG forensic tools aligned with course lectures: (i) <strong>CRP-5 <code>SOF0</code> Dimension Repair</strong> (<code>repair_jpeg_sof0_dimensions</code>), which patches corrupted width bytes that induce diagonal striping; and (ii) an <strong>Orphaned JPEG Fragment Probe</strong> (<code>analyze_orphaned_jpeg_fragment</code>), verifying high entropy, <code>0xFF00</code> byte stuffing, and sequential restart markers (<code>0xFFD0</code>&ndash;<code>0xFFD7</code>) in headerless raw scan slices following Uzun et al. [6].</p>

<h2>5. Experimental Evaluation and Empirical Results</h2>

<h3>5.1 Experimental Setup and Benchmark Corpus</h3>
<p>We constructed a deterministic, reproducible benchmark suite (<code>datasets/generate_datasets.py</code> and <code>benchmarks/run_assignment3_eval.py</code>) comprising <strong>14 raw disk images</strong> (4,096-byte clusters) spanning PNG (Dynamic Huffman photographic image, 10 clusters), ZIP (multi-member structured telemetry archive, 5 clusters), and 24-bit BMP (structured scene, 4 clusters), interspersed with high-entropy random binary decoys, ASCII foreign log blocks, and zero-filled slack. All four implemented algorithms&mdash;<code>Signature-Contiguous</code>, <code>Classic-BGC</code>, <code>Fast-BGC</code>, and <code>Hybrid-OO-BGC</code>&mdash;were evaluated strictly by <strong>bit-exact SHA-256 identity</strong> against the original unfragmented ground-truth files on macOS (Python 3.8.9, single-threaded).</p>

<div class="kpi-strip">
  <div class="kpi"><div class="v">{s_sig['recovery_rate_pct']}% ({s_sig['recovered']}/{s_sig['total']})</div><div class="l">Signature-Contiguous Baseline</div></div>
  <div class="kpi"><div class="v">{s_bgc['recovery_rate_pct']}% ({s_bgc['recovered']}/{s_bgc['total']})</div><div class="l">Classic-BGC ({s_bgc['total_calls']} calls, {s_bgc['total_ms']:.0f}ms)</div></div>
  <div class="kpi"><div class="v">{s_fast['recovery_rate_pct']}% ({s_fast['recovered']}/{s_fast['total']})</div><div class="l">Fast-BGC ({s_fast['total_calls']} calls, {s_fast['total_ms']:.0f}ms)</div></div>
  <div class="kpi" style="border-top-color:#15803d"><div class="v" style="color:#15803d">{s_oo['recovery_rate_pct']}% ({s_oo['recovered']}/{s_oo['total']})</div><div class="l">Hybrid-OO-BGC ({s_oo['total_calls']} calls, {s_oo['total_ms']:.0f}ms)</div></div>
</div>

<figure>
  {build_svg_charts(bench)}
  <figcaption><strong>Figure 3.</strong> Empirical benchmark results across our 14-case forensic corpus: (a) exact SHA-256 recovery rate grouped by fragmentation topology; (b) validator call scaling as gap size <em>G</em> increases from 1 to 32 clusters on bi-fragmented PNG images.</figcaption>
</figure>

<h3>5.2 Per-Case Quantitative Results</h3>
<p>Table 2 details the exact per-case outcome, number of validator invocations, and wall-clock execution time across all 14 benchmark images. Three core findings emerge directly from the measurements:</p>
<ul>
  <li><strong>Complete Out-of-Order &amp; Multi-Fragment Superiority:</strong> While <code>Signature-Contiguous</code> recovers only the contiguous baseline (1/14) and both <code>Classic-BGC</code> and <code>Fast-BGC</code> plateau at 57.1% (8/14, failing every out-of-order and <em>k</em>&ge;3 case), <code>Hybrid-OO-BGC</code> achieves <strong>100.0% (14/14) bit-exact SHA-256 recovery</strong>&mdash;including reverse bi-fragmented PNG/ZIP/BMP (<em>s</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>), a 10-cluster 3-fragment scrambled PNG (<code>[13, 1, 2, 5..11]</code> in 83 calls), a 4-fragment scrambled ZIP (<code>[3, 8, 1, 5, 6]</code>), and a 3-fragment scrambled BMP via MED beam search.</li>
  <li><strong>Quadratic vs. Linear Complexity Reduction:</strong> On bi-fragmented PNG images as gap size grows from <em>G</em>=1 to <em>G</em>=32, <code>Classic-BGC</code> escalates quadratically from 3 to <strong>778</strong> validator calls (total 1,225 calls / {s_bgc['total_ms']:.1f} ms across the corpus). Decoder error-offset localization in <code>Fast-BGC</code> cuts calls by <strong>58.0%</strong> (514 calls / {s_fast['total_ms']:.1f} ms), and container-length locking in <code>Hybrid-OO-BGC</code> reduces total corpus calls even further to <strong>{s_oo['total_calls']} calls ({s_oo['total_ms']:.1f} ms)</strong>&mdash;a <strong>62.9% call reduction and 1.68&times; speedup over Classic-BGC</strong> despite solving 6 additional hard out-of-order cases.</li>
  <li><strong>JPEG Repair &amp; Orphaned Fragment Verification:</strong> On <code>corrupt_width_sample.jpg</code>, patching the corrupted <code>SOF0</code> width from {jrep['original_dims']['width']}&times;{jrep['original_dims']['height']} back to {jrep['patched_dims']['width']}&times;{jrep['patched_dims']['height']} restored the exact original JPEG SHA-256 (<code>exact_sha256_restored={jrep['exact_sha256_restored']}</code>). On headerless <code>orphaned_jpeg_scan.bin</code> ({orphan['size_bytes']} B), the probe confirmed Shannon entropy {orphan['shannon_entropy']} b/B, {orphan['ff00_stuffed_count']} <code>0xFF00</code> stuffed bytes, {len(orphan['restart_markers'])} sequential restart markers (<code>FFD0</code>&ndash;<code>FFD6</code>), and zero invalid markers.</li>
</ul>

<div style="page-break-inside: avoid;">
<p style="font-family:Helvetica,Arial,sans-serif;font-size:8.6pt;color:#0f2544;margin:6px 0 3px;"><strong>Table 2.</strong> Per-case bit-exact SHA-256 recovery results across the 14-image corpus. Parentheses show <code>(validator calls, runtime ms)</code>.</p>
<table>
  <thead>
    <tr>
      <th>Case ID</th>
      <th>Type</th>
      <th>Fragmentation Topology</th>
      <th>Signature-Contig</th>
      <th>Classic-BGC</th>
      <th>Fast-BGC</th>
      <th>Hybrid-OO-BGC (Ours)</th>
    </tr>
  </thead>
  <tbody>
    {"".join(case_rows)}
  </tbody>
</table>
</div>

<figure>
  <img src="{shot_uri}" style="width:70%; border:1px solid #cbd5e1; border-radius:5px; box-shadow: 0 2px 6px rgba(15,37,68,0.08);" />
  <figcaption><strong>Figure 4.</strong> Live execution of <code>Hybrid-OO-BGC</code> inside our OpenForensics Workbench on <code>12_oo_trifrag_png.raw</code>, showing the physical cluster map (header at cluster 13, payload at 1&ndash;2 and 5&ndash;10, footer at 11, noise gaps at 3, 4, 12), comparative results table, bit-exact restored PNG thumbnail, and JPEG CRP-5 / orphaned scan modules.</figcaption>
</figure>

<h2>6. Forensic Limitations and Conclusion</h2>
<p>Consistent with ISO/IEC 27042 and digital forensics scientific rigor, three scope boundaries of our implementation must be explicitly stated. First, like all content-based carvers, <code>Hybrid-OO-BGC</code> cannot reconstruct clusters that have been physically overwritten or zero-wiped. Second, for highly fragmented files (<em>k</em> &ge; 5) embedded inside terabyte-scale unallocated pools containing thousands of homogeneous high-entropy encrypted blocks, fixed-width beam search (<em>W</em>=6) may prune the true trajectory unless combined with GPU-accelerated fragment pre-classification or parallel unique-path matching. Third, cryptographic SHA-256 verification of a carved artifact establishes <em>content identity</em> on the imaged medium, but does not by itself establish file ownership, creation time, or user intent; carved artifacts must be corroborated with file system journals, event logs, and chain-of-custody records.</p>

<p>In summary, this study systematically compared six fragmentation carving paradigms and demonstrated that bridging exact container-length constraints, semantic stream validation (PNG filter bytes and ZIP decompressed bigram coherence), and continuity-based beam search yields a practical, deterministic out-of-order carver that dramatically outperforms both signature carving and classic BGC in recovery completeness and computational efficiency.</p>

<h2>References</h2>
<div class="refs">
  <p>[1] S. L. Garfinkel, &ldquo;Carving contiguous and fragmented files with fast object validation,&rdquo; <em>Digital Investigation</em>, vol. 4, pp. S2&ndash;S12, DFRWS 2007.</p>
  <p>[2] M. I. Cohen, &ldquo;Advanced carving techniques,&rdquo; <em>Digital Investigation</em>, vol. 4, no. 3&ndash;4, pp. 119&ndash;128, 2007.</p>
  <p>[3] K. Shanmugasundaram and N. Memon, &ldquo;Automatic reassembly of document fragments via data compression,&rdquo; in <em>Proc. DFRWS</em>, 2003.</p>
  <p>[4] A. Pal, H. T. Sencar, and N. Memon, &ldquo;Detecting file fragmentation point using sequential hypothesis testing,&rdquo; <em>Digital Investigation</em>, vol. 5, pp. S2&ndash;S13, DFRWS 2008.</p>
  <p>[5] A. Pal and N. Memon, &ldquo;The evolution of file carving,&rdquo; <em>IEEE Signal Processing Magazine</em>, vol. 26, no. 2, pp. 59&ndash;71, Mar. 2009.</p>
  <p>[6] E. Uzun and H. T. Sencar, &ldquo;Carving orphaned JPEG file fragments,&rdquo; <em>IEEE Transactions on Information Forensics and Security</em>, vol. 10, no. 8, pp. 1549&ndash;1563, Aug. 2015.</p>
  <p>[7] B. Carrier, <em>File System Forensic Analysis</em>. Addison-Wesley Professional, 2005.</p>
  <p>[8] X. Lin, <em>Introductory Computer Forensics: A Hands-on Practical Approach</em>. Springer, 2018.</p>
  <p>[9] ISO/IEC 27037:2012 &amp; ISO/IEC 27042:2015, <em>Guidelines for Identification, Collection, Acquisition, Preservation, Analysis and Interpretation of Digital Evidence</em>.</p>
</div>

</body>
</html>
"""

    out_pdf_ws = os.path.join(WORKSPACE, "Assignment3_Fragmentation_Gap_Carving_202622080504_HaoyangWu.pdf")
    out_pdf_docs = os.path.join(ROOT, "docs", "Assignment3_Fragmentation_Gap_Carving_202622080504_HaoyangWu.pdf")
    chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        html_p = os.path.join(td, "assignment3.html")
        prof_dir = os.path.join(td, "chrome_prof")
        with open(html_p, "w", encoding="utf-8") as f:
            f.write(html)
        subprocess.run(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                f"--user-data-dir={prof_dir}",
                "--no-pdf-header-footer",
                f"--print-to-pdf={out_pdf_ws}",
                f"file://{html_p}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    # Copy to repo docs/ as well
    with open(out_pdf_ws, "rb") as sf, open(out_pdf_docs, "wb") as df:
        df.write(sf.read())
    print(f"Generated Assignment 3 PDF: {out_pdf_ws} ({os.path.getsize(out_pdf_ws):,} bytes)")


if __name__ == "__main__":
    build_report()
