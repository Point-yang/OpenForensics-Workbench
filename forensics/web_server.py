"""Zero-Dependency Interactive Web Forensic Workbench Server.

Serves the single-page forensic dashboard (`forensics/static/index.html`) and
RESTful JSON endpoints backed directly by our core Python forensic modules.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict
from urllib.parse import urlparse

from .carving import (
    analyze_orphaned_jpeg_fragment,
    carve_classic_bgc,
    carve_contiguous,
    carve_fast_bgc,
    carve_out_of_order,
    classify_block,
    parse_jpeg_markers,
    repair_jpeg_sof0_dimensions,
    _split_clusters,
)
from .evidence import EvidenceVault
from .filesystem import parse_fat32_image, parse_ntfs_mft
from .image_forensics import full_image_forensic_analysis
from .log_forensics import parse_dormselect_investigation, reconstruct_agent_incident


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DATASETS_DIR = os.path.join(ROOT, "datasets")
BENCHMARKS_DIR = os.path.join(ROOT, "benchmarks")


def _build_default_vault() -> Dict[str, Any]:
    vault = EvidenceVault(case_id="ADF-2026-INTEGRATED")
    candidates = [
        ("datasets/filesystem_corpus/usb_case_fat32.img", "USB-72 FAT32 Forensic Image"),
        ("datasets/filesystem_corpus/ntfs_timestomp.mft", "Workstation NTFS $MFT Extract"),
        ("datasets/carving_corpus/12_oo_trifrag_png.raw", "3-Fragment Out-of-Order Disk Image"),
        ("datasets/image_corpus/forged_copymove.png", "Suspect Copy-Move Image Exhibit"),
        ("datasets/image_corpus/forged_bam_smoothed.png", "Suspect JPEG BAM Retouched Exhibit"),
        ("datasets/log_corpus/dormselect_access.log", "DormSelect Gateway Access Log"),
        ("datasets/log_corpus/agent_case_r17.json", "AI Agent Run R17 Telemetry Bundle"),
    ]
    for rel, label in candidates:
        full = os.path.join(ROOT, rel)
        if os.path.exists(full):
            vault.acquire(full, label=label, notes="Read-only acquisition verified before examination")
    verifications = vault.verify_all()
    vault.add_claim(
        question="Was confidential report.pdf present on USB-72?",
        claim_statement="Deleted FDT entry ?EPORT.PDF recovered from unallocated FAT32 clusters 4-5 with matching SHA-256.",
        evidence_refs=["EX-001"],
        strength="Observed",
        limitations="Matching hash proves content identity on USB-72, not which individual copied or deleted it.",
    )
    vault.add_claim(
        question="Were NTFS timestamps manipulated on exfil_stage.bin?",
        claim_statement="$STANDARD_INFORMATION Created timestamp precedes $FILE_NAME Created by 180.6 days with zero sub-second ticks.",
        evidence_refs=["EX-002"],
        strength="Inferred",
        limitations="Requires $UsnJrnl / Prefetch corroboration to attribute SetFileTime() execution to an actor.",
    )
    vault.add_claim(
        question="Did AI Agent R17 violate user freeze and delete contacts_db.contacts?",
        claim_statement="Clock-corrected DB audit (E4) links Q42/TX42 COMMIT (120 rows deleted) directly to R17 tool trace (E3).",
        evidence_refs=["EX-007"],
        strength="Supported",
        limitations="Full assembled LLM prompt was not retained; observable tool execution does not prove model intent.",
    )
    out = vault.to_dict()
    out["verifications"] = verifications
    return out


class ForensicRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # Keep server stdout concise

    def _send_json(self, obj: Any, status: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path in ("/", "/index.html"):
                with open(os.path.join(STATIC_DIR, "index.html"), "rb") as f:
                    self._send_bytes(f.read(), "text/html; charset=utf-8")
                return
            if path == "/api/overview":
                bench_path = os.path.join(BENCHMARKS_DIR, "assignment3_results.json")
                bench = json.load(open(bench_path)) if os.path.exists(bench_path) else {}
                carve_manifest_path = os.path.join(DATASETS_DIR, "carving_corpus", "manifest.json")
                carve_cases = json.load(open(carve_manifest_path)) if os.path.exists(carve_manifest_path) else []
                self._send_json(
                    {
                        "vault": _build_default_vault(),
                        "carving_benchmark": bench.get("summary", {}),
                        "carving_cases": [
                            {"case_id": c["case_id"], "filename": c["filename"], "topology": c["topology"], "file_type": c["file_type"]}
                            for c in carve_cases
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
                )
                return
            self._send_json({"error": f"Unknown endpoint {path}"}, status=404)
        except Exception as exc:
            self._send_json({"error": str(exc), "trace": traceback.format_exc()}, status=500)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()

            if path == "/api/filesystem/analyze":
                fs_type = body.get("fs_type", "ntfs")
                if body.get("file_base64"):
                    raw = base64.b64decode(body["file_base64"])
                    source_name = body.get("filename", "uploaded.bin")
                else:
                    preset = body.get("preset", "ntfs_timestomp.mft" if fs_type == "ntfs" else "usb_case_fat32.img")
                    fpath = os.path.join(DATASETS_DIR, "filesystem_corpus", os.path.basename(preset))
                    with open(fpath, "rb") as f:
                        raw = f.read()
                    source_name = os.path.basename(preset)
                res = parse_ntfs_mft(raw) if fs_type == "ntfs" else parse_fat32_image(raw)
                res["source_name"] = source_name
                res["source_sha256"] = hashlib.sha256(raw).hexdigest()
                # Cross-check USB ground-truth source report.pdf hash when inspecting usb_case_fat32.img
                gt_pdf = os.path.join(DATASETS_DIR, "filesystem_corpus", "usb_source_report.pdf")
                if fs_type == "fat32" and os.path.exists(gt_pdf):
                    with open(gt_pdf, "rb") as gf:
                        res["reference_source_report_sha256"] = hashlib.sha256(gf.read()).hexdigest()
                self._send_json(res)
                return

            if path == "/api/carving/run":
                cluster_size = int(body.get("cluster_size", 4096))
                if body.get("file_base64"):
                    raw = base64.b64decode(body["file_base64"])
                    source_name = body.get("filename", "uploaded.raw")
                    gt_info = None
                else:
                    preset = os.path.basename(body.get("preset", "12_oo_trifrag_png.raw"))
                    fpath = os.path.join(DATASETS_DIR, "carving_corpus", preset)
                    with open(fpath, "rb") as f:
                        raw = f.read()
                    source_name = preset
                    mpath = os.path.join(DATASETS_DIR, "carving_corpus", "manifest.json")
                    gt_info = next((c for c in json.load(open(mpath)) if c["filename"] == preset), None)

                clusters = _split_clusters(raw, cluster_size)
                cluster_map = [{"index": i, "class": classify_block(c)} for i, c in enumerate(clusters)]

                algo_results = {}
                for name, fn in (
                    ("Signature-Contiguous", lambda b: carve_contiguous(b, cluster_size)),
                    ("Classic-BGC", lambda b: carve_classic_bgc(b, cluster_size, max_gap=64)),
                    ("Fast-BGC", lambda b: carve_fast_bgc(b, cluster_size, max_gap=64)),
                    ("Hybrid-OO-BGC", lambda b: carve_out_of_order(b, cluster_size, max_fragments=4, beam_width=6)),
                ):
                    carved = fn(raw)
                    summaries = []
                    for c in carved:
                        s = c.to_summary()
                        if gt_info:
                            s["matches_ground_truth"] = (c.sha256 == gt_info["ground_truth_sha256"])
                        if c.file_type == "png":
                            s["preview_png_base64"] = base64.b64encode(c.data).decode("ascii")
                        summaries.append(s)
                    algo_results[name] = summaries

                # Also attach JPEG SOF0 repair & Orphaned JPEG probe demos
                corrupt_p = os.path.join(DATASETS_DIR, "carving_corpus", "corrupt_width_sample.jpg")
                orphan_p = os.path.join(DATASETS_DIR, "carving_corpus", "orphaned_jpeg_scan.bin")
                jpeg_demo = {}
                if os.path.exists(corrupt_p):
                    cbytes = open(corrupt_p, "rb").read()
                    rep = repair_jpeg_sof0_dimensions(cbytes, new_width=128)
                    jpeg_demo["sof0_repair"] = {
                        "original_dimensions": rep["original_dimensions"],
                        "patched_dimensions": rep["patched_dimensions"],
                        "sof_offset": rep["sof_offset"],
                        "original_sha256": rep["original_sha256"][:16] + "...",
                        "patched_sha256": rep["patched_sha256"][:16] + "...",
                    }
                if os.path.exists(orphan_p):
                    jpeg_demo["orphan_probe"] = analyze_orphaned_jpeg_fragment(open(orphan_p, "rb").read())

                self._send_json(
                    {
                        "source_name": source_name,
                        "disk_size_bytes": len(raw),
                        "cluster_size": cluster_size,
                        "total_clusters": len(clusters),
                        "cluster_map": cluster_map,
                        "ground_truth": gt_info,
                        "algorithms": algo_results,
                        "jpeg_lab": jpeg_demo,
                    }
                )
                return

            if path == "/api/image/analyze":
                if body.get("file_base64"):
                    raw = base64.b64decode(body["file_base64"])
                    source_name = body.get("filename", "uploaded.png")
                else:
                    preset = os.path.basename(body.get("preset", "forged_copymove.png"))
                    fpath = os.path.join(DATASETS_DIR, "image_corpus", preset)
                    with open(fpath, "rb") as f:
                        raw = f.read()
                    source_name = preset
                res = full_image_forensic_analysis(raw)
                res["source_name"] = source_name
                res["source_sha256"] = hashlib.sha256(raw).hexdigest()
                self._send_json(res)
                return

            if path == "/api/logs/dormselect":
                log_dir = os.path.join(DATASETS_DIR, "log_corpus")
                acc = body.get("access_log") or open(os.path.join(log_dir, "dormselect_access.log")).read()
                bod = body.get("bodies_csv") or open(os.path.join(log_dir, "dormselect_bodies.csv")).read()
                accts = body.get("accounts_csv") or open(os.path.join(log_dir, "dormselect_accounts.csv")).read()
                alloc = body.get("allocations_csv") or open(os.path.join(log_dir, "dormselect_allocations.csv")).read()
                self._send_json(parse_dormselect_investigation(acc, bod, accts, alloc))
                return

            if path == "/api/logs/agent":
                if body.get("case_payload"):
                    payload = body["case_payload"]
                else:
                    preset = os.path.basename(body.get("preset", "agent_case_r17.json"))
                    fpath = os.path.join(DATASETS_DIR, "log_corpus", preset)
                    payload = json.load(open(fpath))
                if "db_clock_offset_sec" in body:
                    payload = dict(payload)
                    payload["db_clock_offset_sec"] = float(body["db_clock_offset_sec"])
                self._send_json(reconstruct_agent_incident(payload))
                return

            self._send_json({"error": f"Unknown endpoint {path}"}, status=404)
        except Exception as exc:
            self._send_json({"error": str(exc), "trace": traceback.format_exc()}, status=500)


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    srv = ThreadingHTTPServer((host, port), ForensicRequestHandler)
    print(f"OpenForensics Workbench running at http://{host}:{port}/", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    run_server()
