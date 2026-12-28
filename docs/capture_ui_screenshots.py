"""Generate crisp live UI screenshots of OpenForensics Workbench using real backend outputs.

Invokes the exact Python forensic modules to compute real API JSON responses,
loads `forensics/static/index.html` in headless Google Chrome, and captures
high-DPI PNG screenshots of every tab into `docs/screenshots/` for the Final
Report and repository README.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensics.carving import (
    analyze_orphaned_jpeg_fragment,
    carve_classic_bgc,
    carve_contiguous,
    carve_fast_bgc,
    carve_out_of_order,
    classify_block,
    repair_jpeg_sof0_dimensions,
    _split_clusters,
)
from forensics.filesystem import parse_fat32_image, parse_ntfs_mft
from forensics.image_forensics import full_image_forensic_analysis
from forensics.log_forensics import parse_dormselect_investigation, reconstruct_agent_incident
from forensics.web_server import _build_default_vault


def build_real_api_bundle() -> dict:
    ds_dir = os.path.join(ROOT, "datasets")
    bench = json.load(open(os.path.join(ROOT, "benchmarks", "assignment3_results.json")))
    carve_manifest = json.load(open(os.path.join(ds_dir, "carving_corpus", "manifest.json")))

    overview = {
        "vault": _build_default_vault(),
        "carving_benchmark": bench["summary"],
        "carving_cases": [
            {"case_id": c["case_id"], "filename": c["filename"], "topology": c["topology"], "file_type": c["file_type"]}
            for c in carve_manifest
        ],
        "image_presets": [
            "forged_copymove.png",
            "forged_bam_smoothed.png",
            "forged_resampled.png",
            "authentic_photo.jpg",
            "authentic_scene.png",
        ],
        "agent_presets": [
            "agent_case_r17.json",
            "agent_case_r18_assignment2.json",
            "agent_case_r18_missing_audit.json",
        ],
    }

    # Filesystem presets (NTFS & FAT32)
    mft_raw = open(os.path.join(ds_dir, "filesystem_corpus", "ntfs_timestomp.mft"), "rb").read()
    fs_ntfs = parse_ntfs_mft(mft_raw)
    fs_ntfs["source_name"] = "ntfs_timestomp.mft"
    fs_ntfs["source_sha256"] = hashlib.sha256(mft_raw).hexdigest()

    fat_raw = open(os.path.join(ds_dir, "filesystem_corpus", "usb_case_fat32.img"), "rb").read()
    fs_fat = parse_fat32_image(fat_raw)
    fs_fat["source_name"] = "usb_case_fat32.img"
    fs_fat["source_sha256"] = hashlib.sha256(fat_raw).hexdigest()
    fs_fat["reference_source_report_sha256"] = hashlib.sha256(
        open(os.path.join(ds_dir, "filesystem_corpus", "usb_source_report.pdf"), "rb").read()
    ).hexdigest()

    # Carving preset: 12_oo_trifrag_png.raw
    carve_fn = "12_oo_trifrag_png.raw"
    c_raw = open(os.path.join(ds_dir, "carving_corpus", carve_fn), "rb").read()
    gt = next(c for c in carve_manifest if c["filename"] == carve_fn)
    clusters = _split_clusters(c_raw, 4096)
    algo_res = {}
    for name, fn in (
        ("Signature-Contiguous", lambda b: carve_contiguous(b, 4096)),
        ("Classic-BGC", lambda b: carve_classic_bgc(b, 4096, max_gap=64)),
        ("Fast-BGC", lambda b: carve_fast_bgc(b, 4096, max_gap=64)),
        ("Hybrid-OO-BGC", lambda b: carve_out_of_order(b, 4096, max_fragments=4, beam_width=6)),
    ):
        carved = fn(c_raw)
        algo_res[name] = []
        for c in carved:
            s = c.to_summary()
            s["matches_ground_truth"] = (c.sha256 == gt["ground_truth_sha256"])
            if c.file_type == "png":
                s["preview_png_base64"] = base64.b64encode(c.data).decode("ascii")
            algo_res[name].append(s)

    rep = repair_jpeg_sof0_dimensions(
        open(os.path.join(ds_dir, "carving_corpus", "corrupt_width_sample.jpg"), "rb").read(), new_width=128
    )
    orphan = analyze_orphaned_jpeg_fragment(
        open(os.path.join(ds_dir, "carving_corpus", "orphaned_jpeg_scan.bin"), "rb").read()
    )
    carve_payload = {
        "source_name": carve_fn,
        "disk_size_bytes": len(c_raw),
        "cluster_size": 4096,
        "total_clusters": len(clusters),
        "cluster_map": [{"index": i, "class": classify_block(c)} for i, c in enumerate(clusters)],
        "ground_truth": gt,
        "algorithms": algo_res,
        "jpeg_lab": {
            "sof0_repair": {
                "original_dimensions": rep["original_dimensions"],
                "patched_dimensions": rep["patched_dimensions"],
                "sof_offset": rep["sof_offset"],
                "original_sha256": rep["original_sha256"][:16] + "...",
                "patched_sha256": rep["patched_sha256"][:16] + "...",
            },
            "orphan_probe": orphan,
        },
    }

    # Image presets: forged_copymove.png and forged_bam_smoothed.png
    img_results = {}
    for preset in ("forged_copymove.png", "forged_bam_smoothed.png"):
        raw_i = open(os.path.join(ds_dir, "image_corpus", preset), "rb").read()
        r = full_image_forensic_analysis(raw_i)
        r["source_name"] = preset
        r["source_sha256"] = hashlib.sha256(raw_i).hexdigest()
        img_results[preset] = r

    # Logs: DormSelect + Agent R17 & R18
    log_dir = os.path.join(ds_dir, "log_corpus")
    dorm = parse_dormselect_investigation(
        open(os.path.join(log_dir, "dormselect_access.log")).read(),
        open(os.path.join(log_dir, "dormselect_bodies.csv")).read(),
        open(os.path.join(log_dir, "dormselect_accounts.csv")).read(),
        open(os.path.join(log_dir, "dormselect_allocations.csv")).read(),
    )
    agent_r17 = reconstruct_agent_incident(json.load(open(os.path.join(log_dir, "agent_case_r17.json"))))
    agent_r18 = reconstruct_agent_incident(json.load(open(os.path.join(log_dir, "agent_case_r18_assignment2.json"))))

    return {
        "overview": overview,
        "fs_ntfs": fs_ntfs,
        "fs_fat": fs_fat,
        "carving": carve_payload,
        "images": img_results,
        "dormselect": dorm,
        "agents": {"agent_case_r17.json": agent_r17, "agent_case_r18_assignment2.json": agent_r18},
    }


def capture_all() -> None:
    bundle = build_real_api_bundle()
    html_src = open(os.path.join(ROOT, "forensics", "static", "index.html"), "r", encoding="utf-8").read()
    shots_dir = os.path.join(ROOT, "docs", "screenshots")
    os.makedirs(shots_dir, exist_ok=True)

    # Inject local preloaded backend router (only active in this temp snapshot file)
    shim = f"""<script>
window.__BUNDLE__ = {json.dumps(bundle)};
const __origFetch = window.fetch;
window.fetch = async (url, opts) => {{
  const b = window.__BUNDLE__;
  const body = opts && opts.body ? JSON.parse(opts.body) : {{}};
  let data = {{}};
  if (url === "/api/overview") data = b.overview;
  else if (url === "/api/filesystem/analyze") data = (body.fs_type === "fat32") ? b.fs_fat : b.fs_ntfs;
  else if (url === "/api/carving/run") data = b.carving;
  else if (url === "/api/image/analyze") data = b.images[body.preset] || b.images["forged_copymove.png"];
  else if (url === "/api/logs/dormselect") data = b.dormselect;
  else if (url === "/api/logs/agent") data = b.agents[body.preset] || b.agents["agent_case_r17.json"];
  return {{ json: async () => data }};
}};
</script>
"""
    snap_html = html_src.replace("<script>", shim + "<script>", 1)

    chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    views = [
        ("01_overview_vault.png", "?tab=overview", "1340,1060"),
        ("02_filesystem_ntfs.png", "?tab=filesystem&preset=ntfs:ntfs_timestomp.mft", "1340,780"),
        ("03_carving_oo_trifrag.png", "?tab=carving&preset=12_oo_trifrag_png.raw", "1340,940"),
        ("04_image_copymove.png", "?tab=image&preset=forged_copymove.png", "1340,860"),
        ("05_image_bam_heatmap.png", "?tab=image&preset=forged_bam_smoothed.png", "1340,860"),
        ("06_logs_agent_dormselect.png", "?tab=logs&preset=agent_case_r17.json", "1340,1120"),
    ]

    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        snap_path = os.path.join(td, "workbench_snap.html")
        prof_dir = os.path.join(td, "chrome_prof")
        with open(snap_path, "w", encoding="utf-8") as f:
            f.write(snap_html)
        for fn, query, winsize in views:
            out_p = os.path.join(shots_dir, fn)
            url = f"file://{snap_path}{query}"
            subprocess.run(
                [
                    chrome,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-sandbox",
                    f"--user-data-dir={prof_dir}",
                    "--hide-scrollbars",
                    "--force-device-scale-factor=2",
                    f"--window-size={winsize}",
                    "--virtual-time-budget=2500",
                    f"--screenshot={out_p}",
                    url,
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
            print(f"Captured {fn}: {os.path.getsize(out_p):,} bytes")


if __name__ == "__main__":
    capture_all()
