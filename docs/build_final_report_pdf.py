"""Build Publication-Grade Final Project PDF Report (202622080504_HaoyangWu.pdf).

Reads verified experimental results directly from `benchmarks/full_platform_results.json`,
embeds vector architecture diagrams and all 6 live UI screenshots from `docs/screenshots/`,
and renders a crisp A4 academic PDF via headless Google Chrome.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.dirname(ROOT)


def img_uri(fn: str) -> str:
    p = os.path.join(ROOT, "docs", "screenshots", fn)
    with open(p, "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode("ascii")


def build_svg_architecture() -> str:
    """Figure 2: Clean Layered System Architecture Diagram (Vector SVG)."""
    return """
<svg viewBox="0 0 760 250" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: -apple-system, Helvetica, Arial, sans-serif;">
  <defs>
    <marker id="arw" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#334155"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="760" height="250" rx="6" fill="#fafcff" stroke="#cbd5e1"/>

  <!-- Layer 1: Presentation -->
  <rect x="16" y="12" width="728" height="44" rx="5" fill="#0f2544"/>
  <text x="30" y="30" font-size="10" font-weight="700" fill="#93c5fd">PRESENTATION LAYER</text>
  <rect x="180" y="20" width="265" height="28" rx="4" fill="#1e40af" stroke="#60a5fa"/>
  <text x="312" y="38" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">Interactive Web Workbench SPA (index.html)</text>
  <rect x="460" y="20" width="270" height="28" rx="4" fill="#0f766e" stroke="#5eead4"/>
  <text x="595" y="38" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">Scriptable CLI Runner (cli.py)</text>

  <line x1="312" y1="56" x2="312" y2="70" stroke="#334155" stroke-width="1.5" marker-end="url(#arw)"/>
  <line x1="595" y1="56" x2="595" y2="70" stroke="#334155" stroke-width="1.5" marker-end="url(#arw)"/>

  <!-- Layer 2: API / Controller -->
  <rect x="16" y="72" width="728" height="34" rx="5" fill="#dbeafe" stroke="#3b82f6"/>
  <text x="380" y="93" text-anchor="middle" font-size="10" font-weight="700" fill="#1e3a8a">
    RESTful JSON API &amp; Orchestration Layer (forensics/web_server.py &middot; Python stdlib ThreadingHTTPServer)
  </text>

  <line x1="88" y1="106" x2="88" y2="122" stroke="#334155" stroke-width="1.3" marker-end="url(#arw)"/>
  <line x1="234" y1="106" x2="234" y2="122" stroke="#334155" stroke-width="1.3" marker-end="url(#arw)"/>
  <line x1="380" y1="106" x2="380" y2="122" stroke="#334155" stroke-width="1.3" marker-end="url(#arw)"/>
  <line x1="526" y1="106" x2="526" y2="122" stroke="#334155" stroke-width="1.3" marker-end="url(#arw)"/>
  <line x1="672" y1="106" x2="672" y2="122" stroke="#334155" stroke-width="1.3" marker-end="url(#arw)"/>

  <!-- Layer 3: Core Forensic Engines -->
  <g transform="translate(16, 124)">
    <rect x="0" y="0" width="138" height="66" rx="5" fill="#fff" stroke="#0f766e" stroke-width="1.4"/>
    <rect x="0" y="0" width="138" height="19" rx="4" fill="#0f766e"/>
    <text x="69" y="13" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">evidence.py</text>
    <text x="7" y="33" font-size="8.3" fill="#1e293b">&bull; ISO/IEC 27037 Vault</text>
    <text x="7" y="45" font-size="8.3" fill="#1e293b">&bull; SHA-256 / MD5 Check</text>
    <text x="7" y="57" font-size="8.3" fill="#1e293b">&bull; Evidence-to-Claim Log</text>

    <rect x="147" y="0" width="138" height="66" rx="5" fill="#fff" stroke="#2563eb" stroke-width="1.4"/>
    <rect x="147" y="0" width="138" height="19" rx="4" fill="#2563eb"/>
    <text x="216" y="13" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">filesystem.py</text>
    <text x="154" y="33" font-size="8.3" fill="#1e293b">&bull; MBR / GPT / FAT32</text>
    <text x="154" y="45" font-size="8.3" fill="#1e293b">&bull; NTFS $MFT &amp; Fixups</text>
    <text x="154" y="57" font-size="8.3" fill="#1e293b">&bull; $SI/$FN Timestomping</text>

    <rect x="294" y="0" width="138" height="66" rx="5" fill="#fff" stroke="#7c3aed" stroke-width="1.4"/>
    <rect x="294" y="0" width="138" height="19" rx="4" fill="#7c3aed"/>
    <text x="363" y="13" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">carving.py</text>
    <text x="301" y="33" font-size="8.3" fill="#1e293b">&bull; Classic &amp; Fast BGC</text>
    <text x="301" y="45" font-size="8.3" fill="#1e293b">&bull; Hybrid-OO-BGC (k&le;4)</text>
    <text x="301" y="57" font-size="8.3" fill="#1e293b">&bull; JPEG SOF0 &amp; Orphan</text>

    <rect x="441" y="0" width="138" height="66" rx="5" fill="#fff" stroke="#d97706" stroke-width="1.4"/>
    <rect x="441" y="0" width="138" height="19" rx="4" fill="#d97706"/>
    <text x="510" y="13" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">image_forensics.py</text>
    <text x="448" y="33" font-size="8.3" fill="#1e293b">&bull; CMFD (Hu 7 Moments)</text>
    <text x="448" y="45" font-size="8.3" fill="#1e293b">&bull; 8&times;8 DCT BAM Heatmap</text>
    <text x="448" y="57" font-size="8.3" fill="#1e293b">&bull; Resampling &amp; Noise</text>

    <rect x="588" y="0" width="140" height="66" rx="5" fill="#fff" stroke="#dc2626" stroke-width="1.4"/>
    <rect x="588" y="0" width="140" height="19" rx="4" fill="#dc2626"/>
    <text x="658" y="13" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">log_forensics.py</text>
    <text x="595" y="33" font-size="8.3" fill="#1e293b">&bull; DormSelect Traffic</text>
    <text x="595" y="45" font-size="8.3" fill="#1e293b">&bull; AI Agent R17/R18</text>
    <text x="595" y="57" font-size="8.3" fill="#1e293b">&bull; UTC Clock Correction</text>
  </g>

  <!-- Layer 4: Data & Verification -->
  <rect x="16" y="204" width="728" height="34" rx="5" fill="#f1f5f9" stroke="#94a3b8"/>
  <text x="380" y="225" text-anchor="middle" font-size="9.5" font-weight="600" fill="#334155">
    Read-Only Evidence Store &middot; Deterministic Synthetic Benchmark Corpus (datasets/) &middot; Automated Verification Suite (tests/ &amp; benchmarks/)
  </text>
</svg>"""


def build_report() -> None:
    res = json.load(open(os.path.join(ROOT, "benchmarks", "full_platform_results.json")))
    c_sum = res["carving"]["summary"]
    img_m = res["image_forensics"]
    fs_m = res["filesystem"]
    ds_accts = res["dormselect"]["accounts"]
    ag_m = res["agent_forensics"]

    s1 = img_uri("01_overview_vault.png")
    s2 = img_uri("02_filesystem_ntfs.png")
    s3 = img_uri("03_carving_oo_trifrag.png")
    s4 = img_uri("04_image_copymove.png")
    s5 = img_uri("05_image_bam_heatmap.png")
    s6 = img_uri("06_logs_agent_dormselect.png")

    # Carving summary table rows
    carve_rows = []
    for name in ("Signature-Contiguous", "Classic-BGC", "Fast-BGC", "Hybrid-OO-BGC"):
        st = c_sum[name]
        bc = st["by_cat"]
        def cp(k: str) -> str:
            x = bc.get(k, {"ok": 0, "total": 0})
            return f"{x['ok']}/{x['total']}"
        bold = " style='font-weight:700;background:#eff6ff;'" if name == "Hybrid-OO-BGC" else ""
        carve_rows.append(
            f"<tr{bold}><td>{name}</td><td>{cp('Contiguous (k=1)')}</td><td>{cp('In-Order Bi-Frag (k=2)')}</td>"
            f"<td>{cp('Out-of-Order Bi-Frag (k=2)')}</td><td>{cp('Multi-Frag Out-of-Order (k=3..4)')}</td>"
            f"<td><strong>{st['recovery_rate_pct']}% ({st['recovered']}/{st['total']})</strong></td>"
            f"<td>{st['total_calls']}</td><td>{st['total_ms']:.1f} ms</td></tr>"
        )

    # Image forgery table rows
    img_rows = []
    img_labels = [
        ("authentic_scene.png", "Authentic Uncompressed Scene (Control)"),
        ("forged_copymove.png", "Copy-Move Forgery (+52, +36 Clone)"),
        ("forged_resampled.png", "2&times; Bilinear Resampled Composite"),
        ("authentic_photo.jpg", "Authentic JPEG Q=55 Baseline (Control)"),
        ("forged_bam_smoothed.png", "Local Unaligned Retouch / Splice (48&times;48)"),
    ]
    for fn, desc in img_labels:
        m = img_m[fn]
        cm_txt = f"<span class='flag'>FLAGGED</span> ({m['cmfd_clusters'][0]['shift_vector']['dx']},{m['cmfd_clusters'][0]['shift_vector']['dy']})" if m["cmfd_detected"] else "<span class='ok'>CLEAN</span>"
        rs_txt = f"<span class='flag'>RESAMPLED</span> ({m['resampling_peak_ratio']:.1f}&times;)" if m["resampling_detected"] else f"<span class='ok'>CLEAN</span> ({m['resampling_peak_ratio']:.1f}&times;)"
        img_rows.append(
            f"<tr><td><code>{fn}</code></td><td>{desc}</td><td>{cm_txt}</td>"
            f"<td><strong>{m['bam_global']:.2f}</strong> ({m['bam_anomalies']} outliers)</td>"
            f"<td>{rs_txt}</td><td>{m['noise_ratio']:.2f}&times;</td></tr>"
        )

    # Agent & DormSelect summary rows
    ag_rows = []
    for fn, label in (
        ("agent_case_r17.json", "Week 4 R17 (DB clock +2.0s, Q42/TX42 COMMIT)"),
        ("agent_case_r18_assignment2.json", "Assignment 2 R18 vs. Cleanup J18 (D18 ROLLBACK, C18 COMMIT)"),
        ("agent_case_r18_missing_audit.json", "Week 4 Classroom R18 (Tool Timeout, DB Audit Missing)"),
    ):
        v = ag_m[fn]
        ag_rows.append(
            f"<tr><td>{label}</td><td><code>{v['verdict']}</code></td><td><strong>{v['responsible_actor']}</strong></td></tr>"
        )

    fat_pdf = [e for e in fs_m["fat32_entries"] if e["filename"].endswith(".PDF")][0]

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Final Report — OpenForensics Workbench (202622080504 Haoyang Wu)</title>
<style>
  @page {{
    size: A4;
    margin: 14.5mm 15mm 15.5mm 15mm;
    @top-left {{ content: "Advanced Digital Forensics · Final Project Report"; font-size: 8pt; color: #64748b; font-family: Helvetica, Arial, sans-serif; }}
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
    font-size: 9.3pt;
    line-height: 1.44;
    color: #1e293b;
    margin: 0;
  }}
  .title-banner {{
    border-top: 4.5px solid #0f2544;
    border-bottom: 1.5px solid #cbd5e1;
    padding: 14px 0 12px;
    margin-bottom: 12px;
    text-align: center;
  }}
  .course-tag {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.5pt;
    letter-spacing: 1.1px;
    text-transform: uppercase;
    color: #2563eb;
    font-weight: 700;
  }}
  h1 {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 17.5pt;
    line-height: 1.2;
    color: #0f2544;
    margin: 6px 0 8px;
  }}
  .subtitle {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 10.2pt;
    color: #475569;
    margin: 0 0 10px;
  }}
  .meta-box {{
    display: inline-block;
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    padding: 7px 14px;
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.8pt;
    color: #1e293b;
    line-height: 1.55;
  }}
  .meta-box a {{ color: #2563eb; font-weight: 700; text-decoration: none; }}
  .abstract {{
    background: #f8fafc;
    border-left: 3.5px solid #0f2544;
    padding: 9px 13px;
    margin: 10px 0 12px;
    font-size: 9pt;
  }}
  .abstract strong {{ font-family: Helvetica, Arial, sans-serif; color: #0f2544; }}
  h2 {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 11.8pt;
    color: #0f2544;
    border-bottom: 1.2px solid #cbd5e1;
    padding-bottom: 3px;
    margin: 14px 0 7px;
    page-break-after: avoid;
  }}
  h3 {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 10pt;
    color: #1d3c6a;
    margin: 10px 0 4px;
    page-break-after: avoid;
  }}
  p {{ margin: 0 0 6px; text-align: justify; }}
  ul, ol {{ margin: 3px 0 7px 18px; padding: 0; }}
  li {{ margin-bottom: 2.5px; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.1pt;
    margin: 5px 0 10px;
    page-break-inside: avoid;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 4px 6px;
    text-align: left;
    vertical-align: top;
  }}
  th {{ background: #0f2544; color: #fff; font-weight: 600; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  code {{
    font-family: "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 8pt;
    background: #f1f5f9;
    padding: 0.5px 3px;
    border-radius: 2px;
  }}
  .tcap {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.4pt;
    color: #0f2544;
    margin: 6px 0 2px;
    page-break-after: avoid;
  }}
  figure {{
    margin: 8px 0 10px;
    text-align: center;
    page-break-inside: avoid;
  }}
  figure img {{
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    box-shadow: 0 1px 5px rgba(15,37,68,0.08);
  }}
  figcaption {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 8.2pt;
    color: #475569;
    margin-top: 4px;
  }}
  .dual-fig {{
    display: flex;
    gap: 10px;
    justify-content: center;
    align-items: flex-start;
  }}
  .dual-fig img {{ width: 49%; }}
  .code-block {{
    background: #0f172a;
    color: #e2e8f0;
    font-family: "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 7.9pt;
    padding: 8px 11px;
    border-radius: 5px;
    line-height: 1.42;
    white-space: pre-wrap;
    margin: 6px 0 10px;
    page-break-inside: avoid;
  }}
  .callout {{
    background: #eff6ff;
    border-left: 3px solid #2563eb;
    padding: 7px 11px;
    font-size: 8.8pt;
    margin: 7px 0 9px;
    page-break-inside: avoid;
  }}
  .ok {{ color: #15803d; font-weight: 700; }}
  .flag {{ color: #dc2626; font-weight: 700; }}
  .refs {{ font-size: 8.4pt; line-height: 1.4; }}
  .refs p {{ padding-left: 18px; text-indent: -18px; margin-bottom: 3.5px; }}
</style>
</head>
<body>

<div class="title-banner">
  <div class="course-tag">University of Electronic Science and Technology of China (UESTC) &middot; Advanced Digital Forensics &middot; Final Project Report</div>
  <h1>OpenForensics Workbench: Design and Implementation of a Course-Aligned Multi-Module Digital Forensics Platform</h1>
  <div class="subtitle">Unifying Evidence Preservation, File System Inspection, Out-of-Order File Carving, Passive Image Forgery Detection, and Network / AI Agent Log Correlation</div>
  <div class="meta-box">
    <strong>Author:</strong> Haoyang Wu (&#21556;&#28009;&#38451;) &nbsp;&middot;&nbsp; <strong>Student ID:</strong> <code>202622080504</code> &nbsp;&middot;&nbsp; <strong>Date:</strong> December 28, 2026<br/>
    <strong>Instructors:</strong> Prof. Haomiao Yang &amp; Assoc. Prof. Ting Yang<br/>
    <strong>Public Git Repository:</strong> <a href="https://github.com/Point-yang/OpenForensics-Workbench">https://github.com/Point-yang/OpenForensics-Workbench</a>
  </div>
</div>

<div class="abstract">
  <strong>Abstract.</strong> Modern digital investigations span heterogeneous evidence tiers&mdash;from raw disk sectors and file system metadata to manipulated digital media, web gateway traffic, and autonomous AI agent telemetry. Existing educational tools typically address only isolated forensic tasks and omit explicit evidentiary boundary tracking. This report presents <strong>OpenForensics Workbench v1.0</strong>, a zero-dependency, pure-Python digital forensics platform featuring both an interactive Web dashboard and a scriptable CLI, whose five core modules directly operationalize the entire curriculum of <em>Advanced Digital Forensics</em>. The software integrates: (1) an ISO/IEC 27037 Evidence Vault with SHA-256 verification and Evidence-to-Claim reporting; (2) binary parsers for MBR/GPT, FAT32 deleted-entry recovery, and NTFS <code>$MFT</code> Timestomping (<code>$SI</code> vs. <code>$FN</code>) and Data Run decoding; (3) a four-algorithm File Carving &amp; JPEG Lab featuring our <strong>Hybrid-OO-BGC</strong> out-of-order carver; (4) a Passive-Blind Image Forgery Lab implementing Copy-Move Detection (Hu's 7 Invariant Moments), 8&times;8 DCT Blocking Artifact Measure (BAM), Resampling Periodicity, and PRNU-style noise analysis; and (5) Network Gateway (DormSelect) and Clock-Corrected AI Agent (R17/R18) log reconstructors. Validated on a deterministic synthetic corpus with 8 automated unit/integration tests passing in 0.60 s, OpenForensics Workbench recovers <strong>100% (14/14)</strong> of contiguous, bi-fragmented, and multi-fragment out-of-order carving cases, detects all simulated NTFS timestomping and copy-move/BAM/resampling image forgeries with zero false positives on authentic controls, and accurately distinguishes committed vs. rolled-back vs. unverified AI agent actions.
</div>

<h2>1. Introduction and Course-Content Alignment</h2>
<p>A core thesis of <em>Advanced Digital Forensics</em> is that sound digital investigation requires both low-level technical reconstruction and disciplined epistemic reasoning: investigators must preserve evidence integrity, correlate independent records across storage, media, network, and application layers, challenge alternative hypotheses, and explicitly declare evidentiary gaps. However, practitioners and graduate researchers frequently juggle disconnected single-purpose utilities (e.g., <code>dd</code>/WinHex for disks, Foremost/Scalpel for carving, MATLAB scripts for image forgery, and ad-hoc grep pipelines for server/agent logs), breaking reproducibility and chain-of-custody continuity.</p>

<p>To unify these workflows into one inspectable, reproducible software system, we designed and implemented <strong>OpenForensics Workbench</strong> entirely in standard-library Python 3 (zero external <code>pip</code> dependencies) paired with a browser-based single-page workbench and CLI. Table 1 maps each implemented module directly to the lectures and standards covered across Weeks 1&ndash;8.</p>

<div style="page-break-inside: avoid;">
<p class="tcap"><strong>Table 1.</strong> Traceability matrix mapping OpenForensics Workbench software modules to Advanced Digital Forensics course content.</p>
<table>
  <thead>
    <tr>
      <th style="width:17%">Software Module</th>
      <th style="width:24%">Course Lecture Source</th>
      <th style="width:36%">Implemented Technical Capabilities</th>
      <th style="width:23%">Forensic Standard / Metric</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>evidence.py</code><br/>(Module 1)</td>
      <td>Week 1 Intro &amp; Case 1 USB Simulation (Prof. Haomiao Yang)</td>
      <td>Read-only acquisition, SHA-256 / SHA-1 / MD5 hashing, working-copy staging, custody audit log, Evidence-to-Claim matrix</td>
      <td>ISO/IEC 27037, ISO/IEC 27042, NIST SP 800-86</td>
    </tr>
    <tr>
      <td><code>filesystem.py</code><br/>(Module 2)</td>
      <td>File System Forensic Analysis (Assoc. Prof. Ting Yang)</td>
      <td>MBR/GPT parser, FAT32 DBR/FAT/FDT <code>0xE5</code> deleted recovery, NTFS <code>$MFT</code> Fixup, <code>$SI</code> vs. <code>$FN</code> Timestomping, <code>$DATA</code> Data Runs &amp; ADS, <code>$Bitmap</code></td>
      <td>Bit-exact deleted PDF SHA-256; MACE delta &amp; sub-second check</td>
    </tr>
    <tr>
      <td><code>carving.py</code><br/>(Module 3)</td>
      <td>File Carving &amp; Orphaned JPEG Fragments (Assoc. Prof. Ting Yang)</td>
      <td>Signature carving, Classic BGC, Fast-BGC, Hybrid-OO-BGC (reverse &amp; <em>k</em>&le;4 out-of-order PNG/ZIP/BMP), JPEG CRP-5 <code>SOF0</code> repair, Uzun orphaned JPEG probe</td>
      <td>Exact SHA-256 recovery rate, validator call count, MED, 0xFF00/RST</td>
    </tr>
    <tr>
      <td><code>image_forensics.py</code><br/>(Module 4)</td>
      <td>Image Forgery Detection 2026 (Assoc. Prof. Ting Yang)</td>
      <td>Pure-Python PNG/BMP codec, Copy-Move Detection (Hu 7 Moments + shift clustering), 8&times;8 DCT BAM heatmap, 1D/2D Resampling DFT, Noise Residual consistency</td>
      <td>Shift-vector localization, BAM <em>B<sub>i</sub></em> outliers, DFT peak ratio</td>
    </tr>
    <tr>
      <td><code>log_forensics.py</code><br/>(Module 5)</td>
      <td>Chapter 2 DormSelect &amp; Week 4 LLM/Agent Forensics (Prof. Haomiao Yang)</td>
      <td>Nginx gateway <code>X-Forwarded-For</code> &amp; response-size mapping (279 vs. 56/74), burst detection; Agent UTC clock-offset correction, op-ID correlation, hypothesis verdicts</td>
      <td>Observed / Reported / Inferred / Gap separation; COMMIT vs ROLLBACK</td>
    </tr>
  </tbody>
</table>
</div>

<h2>2. Software Functions and Forensic Workflow</h2>
<p>OpenForensics Workbench structures every investigation around the four-phase forensic lifecycle taught in Week 1&mdash;<em>Identify &rarr; Collect &amp; Preserve &rarr; Examine &amp; Analyze &rarr; Report with Limitations</em>&mdash;exposed through five interactive Web tabs and nine CLI subcommands:</p>
<ol>
  <li><strong>Tab 1 &mdash; Evidence Vault &amp; Overview:</strong> Registers source exhibits, computes SHA-256/MD5 digests before examination, verifies read-only integrity on demand, displays corpus benchmark KPIs, and aggregates an integrated <em>Evidence-to-Claim Matrix</em> explicitly distinguishing <code>Observed</code> facts, <code>Inferred</code> findings, and <code>Limitations</code> (Figure 1).</li>
  <li><strong>Tab 2 &mdash; File System &amp; NTFS <code>$MFT</code> Inspector:</strong> Accepts raw FAT32 volume images or NTFS <code>$MFT</code> extracts (via preset loader or custom browser file upload). Recovers deleted <code>0xE5</code> FAT32 directory entries with automatic cross-checking against reference source hashes, and flags NTFS <code>$SI</code>&ndash;<code>$FN</code> Timestomping and hidden Alternate Data Streams (ADS) alongside decoded non-resident Data Runs.</li>
  <li><strong>Tab 3 &mdash; Fragmentation Gap Carver &amp; JPEG Lab:</strong> Visualizes physical disk clusters as a color-coded topology map (headers, reassembled fragments with logical sequence numbers, footers, noise gaps, zero slack), executes all four carving algorithms side-by-side with runtime and validator-call telemetry, previews restored bit-exact PNG artifacts, and provides interactive JPEG <code>SOF0</code> width repair and orphaned scan diagnostics.</li>
  <li><strong>Tab 4 &mdash; Passive-Blind Image Forgery Lab:</strong> Accepts PNG, BMP, or JPEG exhibits (built-in or uploaded) and renders side-by-side panels of the Original Exhibit, Copy-Move Localization Overlay (cyan source vs. red clone), and Colorized 8&times;8 DCT BAM Heatmap, paired with a four-detector quantitative assessment table.</li>
  <li><strong>Tab 5 &mdash; Network Traffic &amp; AI Agent Forensics:</strong> Split-screen investigative workspace featuring (5A) the <em>AI Agent Forensic Reconstructor</em> with interactive database clock-offset adjustment (e.g., <code>+2.0 s</code>), UTC-normalized timeline, shared operation-ID linking, and competing-hypothesis verdicts; and (5B) the <em>DormSelect Gateway Traffic Analyzer</em> highlighting automated bursts versus manual baselines and explicit evidentiary gaps.</li>
</ol>

<figure>
  <img src="{s1}" style="width:88%;" />
  <figcaption><strong>Figure 1.</strong> OpenForensics Workbench Tab 1 (Evidence Vault &amp; Overview): live KPI summary, ISO/IEC 27037 SHA-256 Chain-of-Custody verification across 7 preserved exhibits, explicit integrity boundary callout, and integrated Evidence-to-Claim Matrix.</figcaption>
</figure>

<h2>3. System Architecture and Detailed Design</h2>
<p>Figure 2 illustrates the four-layer software architecture of OpenForensics Workbench. A central engineering decision was maintaining <strong>strict zero third-party runtime dependencies</strong>: image codecs (PNG/BMP), cryptographic hashing, binary struct unpacking, 2-D 8&times;8 DCT transforms, DFT spectral analysis, zlib/ZIP stream validators, and the multi-threaded HTTP REST server are all built solely on Python 3's standard library (with optional macOS <code>sips</code> fallback for JPEG pixel decoding). Consequently, any forensic examiner or instructor can clone the repository and immediately run the full GUI, CLI, benchmarks, and unit tests via <code>python3 cli.py serve</code> without environment conflicts.</p>

<figure>
  {build_svg_architecture()}
  <figcaption><strong>Figure 2.</strong> Four-layer modular architecture of OpenForensics Workbench separating presentation (Web SPA &amp; CLI), RESTful API routing, five core pure-Python forensic engines, and read-only evidence/benchmark datasets.</figcaption>
</figure>

<p>All analytical routines operate exclusively on in-memory copies or read-only file descriptors; original exhibit files are never mutated during inspection. Table 2 documents the public REST API endpoints and corresponding CLI commands.</p>

<div style="page-break-inside: avoid;">
<p class="tcap"><strong>Table 2.</strong> Public REST API endpoints (<code>forensics/web_server.py</code>) and CLI commands (<code>cli.py</code>).</p>
<table>
  <thead>
    <tr>
      <th style="width:28%">REST Endpoint</th>
      <th style="width:33%">Equivalent CLI Command</th>
      <th style="width:39%">Primary Function &amp; JSON Output</th>
    </tr>
  </thead>
  <tbody>
    <tr><td><code>GET /api/overview</code></td><td><code>python3 cli.py hash &lt;file&gt;</code></td><td>Vault exhibits, SHA-256 checks, claims, presets, carving summary</td></tr>
    <tr><td><code>POST /api/filesystem/analyze</code></td><td><code>python3 cli.py fs --type ntfs|fat32 &lt;img&gt;</code></td><td>FAT32 FDT/cluster recovery or NTFS <code>$MFT</code> Timestomp &amp; Data Runs</td></tr>
    <tr><td><code>POST /api/carving/run</code></td><td><code>python3 cli.py carve --algo all &lt;raw&gt;</code></td><td>4-algorithm carving benchmark, cluster map, SHA-256, JPEG lab</td></tr>
    <tr><td><code>POST /api/image/analyze</code></td><td><code>python3 cli.py image &lt;img&gt;</code></td><td>CMFD Hu overlay, 8&times;8 DCT BAM heatmap, Resampling DFT, Noise</td></tr>
    <tr><td><code>POST /api/logs/agent</code></td><td><code>python3 cli.py agent &lt;case.json&gt;</code></td><td>Clock-corrected UTC timeline, Op-ID correlation, hypothesis verdict</td></tr>
    <tr><td><code>POST /api/logs/dormselect</code></td><td><code>python3 cli.py dormselect &lt;log_dir&gt;</code></td><td>Gateway response-size inference, burst detection, account/room join</td></tr>
  </tbody>
</table>
</div>

<h2>4. Core Algorithm Implementation</h2>

<h3>4.1 File System Binary Parsers &amp; Timestomping Detection (<code>forensics/filesystem.py</code>)</h3>
<p>Our file system engine parses binary volume and metadata structures directly via <code>struct.unpack_from</code>:</p>
<ul>
  <li><strong>FAT32 Recovery:</strong> Parses the DOS Boot Record (bytes/sector, sectors/cluster, reserved/FAT/data offsets), decodes 32-byte Root FDT entries and 16-bit DOS timestamp bitfields, identifies deleted entries marked with leading byte <code>0xE5</code> whose FAT chain was zeroed upon deletion, and reconstructs contiguous payload clusters from the preserved start cluster (high/low 16-bit fields) for SHA-256 verification.</li>
  <li><strong>NTFS <code>$MFT</code> &amp; Timestomping:</strong> Validates 1,024-byte <code>FILE</code> records by verifying and reversing the Update Sequence Array (USA) Fixup bytes at sector boundaries (offsets 510 and 1,022). Walks attribute chains to decode <code>0x10 ($STANDARD_INFORMATION)</code> and <code>0x30 ($FILE_NAME)</code> Windows 64-bit FILETIME timestamps (100 ns ticks since 1601-01-01). Flags suspected user-mode <code>SetFileTime()</code> <em>Timestomping</em> whenever <code>$SI Created</code> precedes <code>$FN Created</code> by &gt; 2 s or exhibits zeroed sub-second ticks while <code>$FN</code> retains NTFS driver precision. Decodes non-resident <code>0x80 ($DATA)</code> runlists using signed little-endian LCN deltas (verified directly against lecture examples <code>11 30 10</code> &rarr; 48 clusters @ LCN 16 and <code>32 39 01 C5 FE 0B</code> &rarr; 313 clusters @ LCN 786,117) and detects named Alternate Data Streams (ADS).</li>
</ul>

<h3>4.2 Hybrid Out-of-Order Fragmentation Gap Carving (<code>forensics/carving.py</code>)</h3>
<p>Beyond standard <code>Signature-Contiguous</code> carving, brute-force <code>Classic-BGC</code> (Garfinkel 2007), and decoder-error-guided <code>Fast-BGC</code>, we implemented <strong>Hybrid-OO-BGC</strong> (detailed thoroughly in our companion Assignment 3 report). Hybrid-OO-BGC integrates (i) exact container-length extraction (PNG <code>IHDR+IDAT</code>, ZIP <code>EOCD</code> <code>cd_off + cd_sz + 22</code>, BMP <code>bfSize</code>); (ii) bidirectional bi-fragmentation probing supporting both in-order (<em>s</em><sub>1</sub> &lt; <em>s</em><sub>2</sub>) and reverse (<em>s</em><sub>2</sub> &le; <em>e</em><sub>2</sub> &lt; <em>s</em><sub>1</sub>) layouts; and (iii) multi-fragment out-of-order beam search (<em>k</em> &le; 4, <em>W</em> = 6) combining incremental DEFLATE/zlib decoding, premature-EOF rejection, semantic PNG scanline filter validation (<code>{{0..4}}</code>), decompressed byte-bigram coherence for ZIP streams, and BMP Mean Edge Difference (MED) continuity. Companion JPEG utilities provide CRP-5 <code>SOF0</code> width-corruption patching and Uzun et al. orphaned JPEG entropy probing (<code>0xFF00</code> byte stuffing and <code>FFD0</code>&ndash;<code>FFD7</code> restart markers).</p>

<h3>4.3 Passive-Blind Image Forgery Detection (<code>forensics/image_forensics.py</code>)</h3>
<p>All four passive-blind detectors operate directly on luminance/RGB matrices decoded by our pure-Python PNG/BMP codec:</p>
<ul>
  <li><strong>Copy-Move Forgery Detection (CMFD):</strong> Extracts overlapping 8&times;8 blocks (stride 4), filters low-variance uniform background patches (&sigma; &lt; 8.0), and builds a 10-D descriptor combining normalized mean, standard deviation, four quadrant means, and log-stabilized <strong>Hu's 7 Invariant Moments</strong> (<em>h</em><sub>1</sub>..<em>h</em><sub>4</sub> from central normalized moments &eta;<sub><em>ij</em></sub>). Features are sorted lexicographically and matched within a local window under Euclidean distance (&le; 0.65) and minimum spatial separation (&ge; 16 px). Quantized shift vectors (<em>dx</em>, <em>dy</em>) are aggregated; clusters with &ge; 6 consensus pairs localize the source (cyan) and cloned (red) regions.</li>
  <li><strong>JPEG 8&times;8 DCT Blocking Artifact Measure (BAM):</strong> Applies an exact separable 2-D 8&times;8 DCT (level-shifted by &minus;128) using precomputed orthogonal basis cosines to every block <em>i</em>, and evaluates the exact course formula against the extracted JPEG <code>DQT</code> (or standard Annex K scaled quantization matrix <em>Q</em>):
    <code>B_i = &sum;<sub>k=1..64</sub> |D_i(k) &minus; Q(k)&middot;round(D_i(k)/Q(k))|</code>, <code>BAM = (1/N)&sum; B_i</code>.
    Blocks exceeding |<em>z</em>| &ge; 1.8 from the global baseline are flagged as local tampering/smoothing anomalies and mapped onto a perceptual turbo heatmap.</li>
  <li><strong>Resampling Periodicity &amp; High-Pass Noise Residual:</strong> Computes horizontal linear-interpolation residuals <em>r</em>[<em>x</em>] = <em>g</em>[<em>x</em>] &minus; 0.5(<em>g</em>[<em>x</em>&minus;1]+<em>g</em>[<em>x</em>+1]), converts them to pixel-wise interpolation probabilities <em>p</em>[<em>x</em>] = exp(&minus;<em>r</em><sup>2</sup>/2&sigma;<sup>2</sup>), and measures the non-DC DFT peak-to-mean spectral ratio (flagging geometric resampling when ratio &ge; 7.0). Simultaneously evaluates a 4&times;4 grid of 3&times;3 high-pass denoised residuals <em>W</em> = <em>I</em> &minus; <em>F</em>(<em>I</em>) (PRNU-inspired) to surface local noise-variance discrepancies across spliced tiles.</li>
</ul>

<h3>4.4 Network Gateway &amp; AI Agent Log Correlation (<code>forensics/log_forensics.py</code>)</h3>
<p>The log engine implements two domain analyzers grounded in Chapter 2 and Week 4:</p>
<ul>
  <li><strong>DormSelect Traffic Correlator:</strong> Parses nginx combined logs (extracting client IPs from <code>X-Forwarded-For</code> and mapping HTTP 200 response byte sizes to inferred business outcomes: <code>279</code>=success, <code>56</code>=not open, <code>74/87</code>=taken), joins JSON HTTP request bodies (<code>userId</code>, <code>bedId</code>) to account and room allocation tables, detects multi-indicator automation bursts (&gt;4 req/s, &ge;5 distinct beds/s, pre-opening submissions, non-browser User-Agent), and automatically tags the missing link between gateway logs and room allocation tables as an explicit evidentiary gap.</li>
  <li><strong>AI Agent Incident Reconstructor:</strong> Normalizes heterogeneous clocks via configurable drift correction (<code>UTC = DB_time &minus; &Delta;<sub>offset</sub></code>), joins user freeze instructions, agent tool logs, background cleanup-job logs, and database audit records strictly via shared operation/transaction IDs (<code>Q42/TX42</code>, <code>D18/C18</code>), differentiates <code>COMMIT</code> from <code>ROLLBACK</code> and <code>TIMEOUT</code>, and evaluates three competing hypotheses into a three-sentence forensic finding (<em>Verdict, Supporting Evidence, Limitations</em>).</li>
</ul>

<h2>5. Experimental Results and Live Demonstrations</h2>
<p>To verify software correctness and reproducibility end-to-end, we built a deterministic dataset generator (<code>datasets/generate_datasets.py</code>), benchmark harness (<code>benchmarks/run_assignment3_eval.py</code>), and 8-case automated unit/integration suite (<code>tests/test_forensics.py</code>). All tests execute in <strong>0.60 s</strong> with <strong>8/8 PASSED</strong>.</p>

<h3>5.1 File System Inspection &amp; Timestomping Results</h3>
<p>On the synthetic FAT32 USB exhibit (<code>usb_case_fat32.img</code>), Module 2 recovered both deleted (<code>0xE5</code>) files&mdash;including <code>{fat_pdf['filename']}</code> ({fat_pdf['file_size']} B across unallocated clusters 4&ndash;5)&mdash;whose recovered SHA-256 (<code>{fat_pdf['sha256'][:20]}...</code>) matched the ground-truth confidential <code>usb_source_report.pdf</code> bit-for-bit. On the NTFS <code>$MFT</code> exhibit (<code>ntfs_timestomp.mft</code>, Figure 3), all 4 records passed USA Fixup validation; Module 2 flagged MFT <code>#41 (exfil_stage.bin)</code> for a 180.6-day <code>$SI</code>&ndash;<code>$FN</code> creation discrepancy and zeroed sub-second ticks, decoded exact lecture Data Runs on <code>#41</code> and deleted <code>#42</code>, and surfaced the concealed 53-byte <code>hidden_payload</code> ADS on <code>#43 (cover_note.txt)</code>.</p>

<figure>
  <img src="{s2}" style="width:88%;" />
  <figcaption><strong>Figure 3.</strong> Live UI screenshot of Tab 2 (File System &amp; MFT Inspector) examining <code>ntfs_timestomp.mft</code>, highlighting <code>#41 exfil_stage.bin</code> Timestomping, decoded non-resident Data Runs, deleted record <code>#42</code>, and Alternate Data Stream alert on <code>#43</code>.</figcaption>
</figure>

<h3>5.2 Fragmentation Gap Carving &amp; JPEG Lab Results</h3>
<p>Table 3 summarizes the 14-image carving benchmark. While <code>Signature-Contiguous</code> recovers only 7.1% (1/14) and both <code>Classic-BGC</code> and <code>Fast-BGC</code> recover 57.1% (8/14, failing every out-of-order and multi-fragment case), <strong>Hybrid-OO-BGC achieves 100.0% (14/14) bit-exact SHA-256 recovery</strong> while reducing total validator calls by <strong>62.9%</strong> compared to Classic-BGC (454 vs. 1,225 calls) and running <strong>1.68&times; faster</strong> (150.6 ms vs. 252.3 ms). Figure 4 displays live execution on the 10-cluster, 3-fragment scrambled PNG case alongside JPEG <code>SOF0</code> width repair (exact SHA-256 restored) and orphaned JPEG scan confirmation (7 restart markers, 4 <code>0xFF00</code> bytes, entropy 7.81 b/B).</p>

<div style="page-break-inside: avoid;">
<p class="tcap"><strong>Table 3.</strong> Empirical benchmark comparison across all 14 raw disk carving cases (strict bit-exact SHA-256 verification).</p>
<table>
  <thead>
    <tr>
      <th>Algorithm</th>
      <th>Contig. (k=1)</th>
      <th>In-Order Bi-Frag</th>
      <th>OO Rev. Bi-Frag</th>
      <th>Multi-Frag OO (k=3..4)</th>
      <th>Overall Exact Recovery</th>
      <th>Total Calls</th>
      <th>Total Time</th>
    </tr>
  </thead>
  <tbody>
    {"".join(carve_rows)}
  </tbody>
</table>
</div>

<figure>
  <img src="{s3}" style="width:84%;" />
  <figcaption><strong>Figure 4.</strong> Live UI screenshot of Tab 3 (Fragmentation Gap Carver &amp; JPEG Lab) on <code>12_oo_trifrag_png.raw</code>, visualizing scrambled cluster topology, 4-algorithm results, bit-exact restored PNG thumbnail, and JPEG CRP-5 / orphaned scan modules.</figcaption>
</figure>

<h3>5.3 Passive-Blind Image Forgery Detection Results</h3>
<p>Table 4 reports quantitative measurements across all five image corpus exhibits, and Figure 5 displays live side-by-side screenshots of our Copy-Move Localization and 8&times;8 DCT BAM Heatmap detectors. Key results:</p>
<ul>
  <li><strong>Zero False Positives on Authentic Controls:</strong> Both <code>authentic_scene.png</code> and <code>authentic_photo.jpg</code> cleanly pass Copy-Move (0 clusters) and Resampling checks, while authentic JPEG Q=55 exhibits low baseline blocking error (<code>BAM = 29.87</code>, 6 outliers).</li>
  <li><strong>Exact Copy-Move &amp; Resampling Detection:</strong> On <code>forged_copymove.png</code> (Figure 5, left), Hu-moment shift consensus pinpoints the exact ground-truth translation vector <code>Shift = (+52, +36)</code>. On <code>forged_resampled.png</code>, the 1-D DFT spectral peak surges to <strong>27.36&times;</strong> the mean spectrum (vs. 5.60&times; authentic).</li>
  <li><strong>Textbook BAM Forgery Localization:</strong> On <code>forged_bam_smoothed.png</code> (Figure 5, right), local unaligned retouching of a 48&times;48 region elevates global BAM from <strong>29.87 to 49.16</strong> and flags exactly <strong>36 anomalous 8&times;8 blocks</strong>&mdash;matching the 6&times;6 tampered grid as a crisp orange-red square on the blue authentic background, corroborated by a <strong>5.54&times;</strong> high-pass noise residual ratio.</li>
</ul>

<div style="page-break-inside: avoid;">
<p class="tcap"><strong>Table 4.</strong> Quantitative passive-blind image forgery detection metrics across authentic and manipulated exhibits.</p>
<table>
  <thead>
    <tr>
      <th>Exhibit File</th>
      <th>Ground-Truth Condition</th>
      <th>Copy-Move (Hu 7)</th>
      <th>8&times;8 DCT BAM (Outliers)</th>
      <th>Resampling DFT</th>
      <th>Noise Ratio</th>
    </tr>
  </thead>
  <tbody>
    {"".join(img_rows)}
  </tbody>
</table>
</div>

<figure>
  <div class="dual-fig">
    <img src="{s4}" />
    <img src="{s5}" />
  </div>
  <figcaption><strong>Figure 5.</strong> Live UI screenshots of Tab 4 (Passive Image Forgery Lab). <em>Left:</em> Copy-Move localization on <code>forged_copymove.png</code> flagging source (cyan) and cloned target (red) at exact <code>Shift=(52, 36)</code>. <em>Right:</em> 8&times;8 DCT BAM Heatmap on <code>forged_bam_smoothed.png</code> isolating all 36 tampered blocks (<code>BAM=49.16</code>, noise ratio <code>5.54&times;</code>).</figcaption>
</figure>

<h3>5.4 Network Traffic &amp; AI Agent Forensic Reconstruction Results</h3>
<p>On the DormSelect corpus (Figure 6, right), Module 5B separates <strong>Account A</strong> (<code>36 req/s</code> peak across <code>25 distinct bedIds</code>, 36 pre-opening calls, <code>node</code> UA &rarr; <code>STRONG_AUTOMATION_INDICATORS</code>) from manual baselines <strong>Account B</strong> and <strong>Account C</strong> (<code>1 req/s</code>, browser UAs &rarr; <code>CONSISTENT_WITH_MANUAL</code>), while explicitly flagging that winning room <code>#412</code> cannot be linked solely from gateway logs without a database allocation audit. Table 5 and Figure 6 (left) demonstrate Module 5A across all three AI Agent scenarios, accurately applying <code>&minus;2.0 s</code> clock correction on R17 and cleanly distinguishing committed agent deletion, rolled-back agent deletion (Cleanup Job J18 responsible), and missing-audit insufficient evidence.</p>

<div style="page-break-inside: avoid;">
<p class="tcap"><strong>Table 5.</strong> AI Agent forensic reconstruction verdicts across all three Week 4 / Assignment 2 scenarios.</p>
<table>
  <thead>
    <tr>
      <th style="width:45%">Scenario &amp; Telemetry Conditions</th>
      <th style="width:30%">Platform Verdict</th>
      <th style="width:25%">Attributed Responsible Actor</th>
    </tr>
  </thead>
  <tbody>
    {"".join(ag_rows)}
  </tbody>
</table>
</div>

<figure>
  <img src="{s6}" style="width:86%;" />
  <figcaption><strong>Figure 6.</strong> Live UI screenshot of Tab 5 (Network Traffic &amp; AI Agent Forensics): clock-corrected R17 UTC timeline (<code>raw 09:05:04 &rarr; 09:05:02 UTC</code>) and competing hypothesis evaluation (left), paired with DormSelect Account A burst detection and evidence-gap separation (right).</figcaption>
</figure>

<h2>6. Limitations, Forensic Boundaries, and Future Work</h2>
<p>In strict adherence to course forensic epistemology, we explicitly report four technical and evidential limitations of the current v1.0 release:</p>
<ol>
  <li><strong>Evidential Scope Boundary:</strong> Matching SHA-256 digests, recovered deleted files, NTFS <code>$SI</code>&ndash;<code>$FN</code> mismatches, and account-level HTTP bursts establish <em>technical observations</em> on devices or accounts&mdash;not physical keyboard attribution or criminal/model intent. Similarly, passive image detector scores (CMFD/BAM/Resampling) are statistical indicators that degrade under heavy social-media recompression or unseen generative pipelines and must be corroborated with provenance metadata.</li>
  <li><strong>Disk &amp; Volume Coverage:</strong> Module 2 currently parses MBR/GPT, FAT32, and standalone NTFS <code>$MFT</code> binaries; full live-volume NTFS <code>$UsnJrnl</code>/<code>$LogFile</code> parsing, ext4/APFS support, and NVMe hidden-namespace/HPA hardware imaging require OS-level block drivers and are planned for v2.0.</li>
  <li><strong>Carving Scalability on Terabyte Media:</strong> While pure-Python <code>Hybrid-OO-BGC</code> executes in 151 ms on our 14-image corpus, terabyte-scale unallocated pools containing millions of clusters would benefit from C/Rust SIMD acceleration and pre-filtering via neural fragment-type classifiers.</li>
  <li><strong>Cloud &amp; Full-Prompt Telemetry:</strong> Module 5 supports single-offset clock correction and structured JSON/nginx logs; extending ingestion to live AWS CloudTrail/ALB OpenTelemetry trace graphs (<code>W3C traceparent</code>) and encrypted LLM provider prompt logs represents a key direction for future research.</li>
</ol>

<h2>7. Repository Structure, Reproducibility, and References</h2>
<p>All source code, deterministic dataset generators, benchmark scripts, automated tests, and documentation are published openly at <a href="https://github.com/Point-yang/OpenForensics-Workbench" style="color:#2563eb;font-weight:700;">https://github.com/Point-yang/OpenForensics-Workbench</a> under the MIT License.</p>

<div class="code-block">OpenForensics-Workbench/
├── cli.py                       # Scriptable CLI entry point (9 subcommands)
├── forensics/
│   ├── evidence.py              # ISO/IEC 27037 Vault, SHA-256/MD5, Claim Matrix
│   ├── filesystem.py            # MBR/GPT, FAT32 deleted recovery, NTFS $MFT &amp; Timestomping
│   ├── carving.py               # Signature, Classic-BGC, Fast-BGC, Hybrid-OO-BGC, JPEG Lab
│   ├── image_forensics.py       # Pure-Python PNG/BMP, CMFD (Hu 7), 8x8 DCT BAM, Resampling
│   ├── log_forensics.py         # DormSelect gateway analyzer &amp; AI Agent R17/R18 reconstructor
│   ├── web_server.py            # Zero-dependency stdlib ThreadingHTTPServer REST API
│   └── static/index.html        # Interactive 5-tab Web Forensic Workbench SPA
├── datasets/generate_datasets.py     # Deterministic FAT32, NTFS, 14-image Carving, Image &amp; Log corpus
├── benchmarks/run_assignment3_eval.py # Empirical evaluation harness exporting verified JSON metrics
├── tests/test_forensics.py           # Automated 8-case unit &amp; integration verification suite
└── docs/                             # Live UI screenshots, PDF report builders &amp; compiled PDFs</div>

<div class="code-block"># Quick-Start Reproducibility (Python 3.8+, zero external pip dependencies):
git clone https://github.com/Point-yang/OpenForensics-Workbench.git
cd OpenForensics-Workbench
python3 datasets/generate_datasets.py      # Regenerate synthetic forensic corpus
python3 benchmarks/run_assignment3_eval.py # Reproduce 14-case carving &amp; platform metrics
python3 -m unittest discover -s tests -v   # Execute all 8 automated tests (OK in ~0.6s)
python3 cli.py serve --port 8765           # Launch Web Workbench at http://127.0.0.1:8765</div>

<h3>References</h3>
<div class="refs">
  <p>[1] ISO/IEC 27037:2012 &amp; ISO/IEC 27042:2015, <em>Information technology &mdash; Security techniques &mdash; Guidelines for identification, collection, acquisition, preservation, analysis and interpretation of digital evidence</em>.</p>
  <p>[2] K. Kent, S. Chevalier, T. Grance, and H. Dang, <em>Guide to Integrating Forensic Techniques into Incident Response</em>, NIST SP 800-86, 2006.</p>
  <p>[3] B. Carrier, <em>File System Forensic Analysis</em>. Addison-Wesley Professional, 2005.</p>
  <p>[4] X. Lin, <em>Introductory Computer Forensics: A Hands-on Practical Approach</em>. Springer, 2018; J. K&auml;vrestad et al., <em>Fundamentals of Digital Forensics</em>, 3rd ed., Springer, 2024.</p>
  <p>[5] S. L. Garfinkel, &ldquo;Carving contiguous and fragmented files with fast object validation,&rdquo; <em>Digital Investigation</em>, vol. 4, pp. S2&ndash;S12, DFRWS 2007.</p>
  <p>[6] A. Pal and N. Memon, &ldquo;The evolution of file carving,&rdquo; <em>IEEE Signal Processing Magazine</em>, vol. 26, no. 2, pp. 59&ndash;71, 2009; E. Uzun and H. T. Sencar, &ldquo;Carving orphaned JPEG file fragments,&rdquo; <em>IEEE TIFS</em>, vol. 10, no. 8, pp. 1549&ndash;1563, 2015.</p>
  <p>[7] H. Farid, <em>Photo Forensics</em>. MIT Press, 2016; M. K. Hu, &ldquo;Visual pattern recognition by moment invariants,&rdquo; <em>IRE Trans. Information Theory</em>, vol. 8, no. 2, pp. 179&ndash;187, 1962.</p>
</div>

</body>
</html>
"""

    out_pdf_ws = os.path.join(WORKSPACE, "202622080504_HaoyangWu.pdf")
    out_pdf_docs = os.path.join(ROOT, "docs", "202622080504_HaoyangWu.pdf")
    chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        html_p = os.path.join(td, "final_report.html")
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
    with open(out_pdf_ws, "rb") as sf, open(out_pdf_docs, "wb") as df:
        df.write(sf.read())
    print(f"Generated Final Report PDF: {out_pdf_ws} ({os.path.getsize(out_pdf_ws):,} bytes)")


if __name__ == "__main__":
    build_report()
