"""Assignment 3 & Final Report Empirical Benchmark Runner.

Evaluates 4 File Carving & Fragmentation Gap Carving algorithms across all 14
synthetic raw disk images in `datasets/carving_corpus/`:
  1. Signature-Contiguous (Baseline Header/Footer)
  2. Classic-BGC (Garfinkel 2007 Brute-Force Bi-Fragmentation Gap Carving)
  3. Fast-BGC (Decoder-Error-Guided + Entropy-Pruned BGC)
  4. Hybrid-OO-BGC (Our Out-of-Order Graph/Decoder-Guided Gap Carver)

Records exact SHA-256 bit-identity recovery, validation call count, elapsed ms,
and category breakdown (Contiguous, In-Order Bi-Frag, Out-of-Order Bi-Frag,
Multi-Fragment Out-of-Order k=3..4), saving JSON results for report charts/tables.
"""

from __future__ import annotations

import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensics.carving import (
    carve_classic_bgc,
    carve_contiguous,
    carve_fast_bgc,
    carve_out_of_order,
    analyze_orphaned_jpeg_fragment,
    parse_jpeg_markers,
    repair_jpeg_sof0_dimensions,
)
from forensics.filesystem import parse_fat32_image, parse_ntfs_mft
from forensics.image_forensics import full_image_forensic_analysis
from forensics.log_forensics import parse_dormselect_investigation, reconstruct_agent_incident


def run_carving_benchmark() -> dict:
    carve_dir = os.path.join(ROOT, "datasets", "carving_corpus")
    with open(os.path.join(carve_dir, "manifest.json"), "r", encoding="utf-8") as f:
        manifest = json.load(f)

    algos = [
        ("Signature-Contiguous", lambda b: carve_contiguous(b, cluster_size=4096)),
        ("Classic-BGC", lambda b: carve_classic_bgc(b, cluster_size=4096, max_gap=64)),
        ("Fast-BGC", lambda b: carve_fast_bgc(b, cluster_size=4096, max_gap=64)),
        ("Hybrid-OO-BGC", lambda b: carve_out_of_order(b, cluster_size=4096, max_fragments=4, beam_width=6)),
    ]

    per_case = []
    agg = {
        name: {"recovered": 0, "total": 0, "total_calls": 0, "total_ms": 0.0, "by_cat": {}}
        for name, _ in algos
    }

    for item in manifest:
        raw_path = os.path.join(carve_dir, item["filename"])
        with open(raw_path, "rb") as f:
            disk = f.read()

        if item["fragment_count"] == 1:
            cat = "Contiguous (k=1)"
        elif item["fragment_count"] == 2 and not item["is_out_of_order"]:
            cat = "In-Order Bi-Frag (k=2)"
        elif item["fragment_count"] == 2 and item["is_out_of_order"]:
            cat = "Out-of-Order Bi-Frag (k=2)"
        else:
            cat = "Multi-Frag Out-of-Order (k=3..4)"

        row = {
            "case_id": item["case_id"],
            "file_type": item["file_type"],
            "topology": item["topology"],
            "category": cat,
            "gap_size": item["gap_size"],
            "fragment_count": item["fragment_count"],
            "is_out_of_order": item["is_out_of_order"],
            "ground_truth_seq": item["ground_truth_seq"],
            "results": {},
        }

        for name, fn in algos:
            t0 = time.perf_counter()
            carved_list = fn(disk)
            elapsed = (time.perf_counter() - t0) * 1000.0
            matched = [c for c in carved_list if c.sha256 == item["ground_truth_sha256"]]
            ok = len(matched) > 0
            calls = matched[0].validation_calls if ok else (carved_list[0].validation_calls if carved_list else 0)
            seq = matched[0].cluster_sequence if ok else (carved_list[0].cluster_sequence if carved_list else [])

            row["results"][name] = {
                "recovered_exact": ok,
                "elapsed_ms": round(elapsed, 3),
                "validation_calls": calls,
                "recovered_seq": seq,
            }

            agg[name]["total"] += 1
            agg[name]["recovered"] += int(ok)
            agg[name]["total_calls"] += calls
            agg[name]["total_ms"] += elapsed
            cat_stat = agg[name]["by_cat"].setdefault(cat, {"ok": 0, "total": 0})
            cat_stat["total"] += 1
            cat_stat["ok"] += int(ok)

        per_case.append(row)

    for name in agg:
        agg[name]["recovery_rate_pct"] = round(100.0 * agg[name]["recovered"] / max(1, agg[name]["total"]), 1)
        agg[name]["total_ms"] = round(agg[name]["total_ms"], 3)

    # Also test JPEG SOF0 repair & Orphaned JPEG probe
    with open(os.path.join(carve_dir, "corrupt_width_sample.jpg"), "rb") as f:
        corrupt_jpg = f.read()
    with open(os.path.join(ROOT, "datasets", "image_corpus", "authentic_photo.jpg"), "rb") as f:
        auth_jpg = f.read()
    repaired = repair_jpeg_sof0_dimensions(corrupt_jpg, new_width=128)
    jpeg_repair_match = repaired["patched_sha256"] == __import__("hashlib").sha256(auth_jpg).hexdigest()

    with open(os.path.join(carve_dir, "orphaned_jpeg_scan.bin"), "rb") as f:
        orphan_probe = analyze_orphaned_jpeg_fragment(f.read())

    out = {
        "carving_cases": per_case,
        "summary": agg,
        "jpeg_sof0_repair": {
            "original_dims": repaired["original_dimensions"],
            "patched_dims": repaired["patched_dimensions"],
            "exact_sha256_restored": jpeg_repair_match,
        },
        "orphaned_jpeg_probe": orphan_probe,
    }
    out_path = os.path.join(ROOT, "benchmarks", "assignment3_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    return out


def run_full_platform_eval() -> dict:
    """Run all 4 forensic platform modules on the synthetic corpus and export metrics."""
    carving_eval = run_carving_benchmark()

    # File systems
    fs_dir = os.path.join(ROOT, "datasets", "filesystem_corpus")
    with open(os.path.join(fs_dir, "usb_case_fat32.img"), "rb") as f:
        fat_res = parse_fat32_image(f.read())
    with open(os.path.join(fs_dir, "ntfs_timestomp.mft"), "rb") as f:
        mft_res = parse_ntfs_mft(f.read())

    # Image Forensics
    img_dir = os.path.join(ROOT, "datasets", "image_corpus")
    img_metrics = {}
    for fn in ("authentic_scene.png", "forged_copymove.png", "forged_resampled.png", "authentic_photo.jpg", "forged_bam_smoothed.png"):
        with open(os.path.join(img_dir, fn), "rb") as f:
            res = full_image_forensic_analysis(f.read())
        img_metrics[fn] = {
            "format": res["header_and_format"]["format"],
            "cmfd_detected": res["copy_move"]["forgery_detected"],
            "cmfd_clusters": res["copy_move"]["dominant_shift_clusters"],
            "cmfd_ratio": res["copy_move"]["flagged_pixel_ratio"],
            "bam_global": res["jpeg_bam"]["global_bam"],
            "bam_std": res["jpeg_bam"]["std_bam"],
            "bam_anomalies": res["jpeg_bam"]["anomalous_block_count"],
            "resampling_detected": res["resampling"]["resampling_detected"],
            "resampling_peak_ratio": res["resampling"]["spectral_peak_to_mean_ratio"],
            "noise_ratio": res["noise_consistency"]["max_to_min_noise_ratio"],
        }

    # Log & Agent Forensics
    log_dir = os.path.join(ROOT, "datasets", "log_corpus")
    with open(os.path.join(log_dir, "dormselect_access.log")) as f:
        acc_log = f.read()
    with open(os.path.join(log_dir, "dormselect_bodies.csv")) as f:
        bod_csv = f.read()
    with open(os.path.join(log_dir, "dormselect_accounts.csv")) as f:
        accts_csv = f.read()
    with open(os.path.join(log_dir, "dormselect_allocations.csv")) as f:
        alloc_csv = f.read()
    dorm_res = parse_dormselect_investigation(acc_log, bod_csv, accts_csv, alloc_csv)

    agent_results = {}
    for fn in ("agent_case_r17.json", "agent_case_r18_assignment2.json", "agent_case_r18_missing_audit.json"):
        with open(os.path.join(log_dir, fn)) as f:
            agent_results[fn] = reconstruct_agent_incident(json.load(f))

    full_out = {
        "carving": carving_eval,
        "filesystem": {
            "fat32_deleted_recovered": fat_res["deleted_count"],
            "fat32_entries": [{k: v for k, v in e.items() if k != "preview"} for e in fat_res["entries"]],
            "ntfs_records": mft_res["total_records_parsed"],
            "ntfs_timestomp_alerts": mft_res["timestomp_alerts"],
        },
        "image_forensics": img_metrics,
        "dormselect": {
            "accounts": dorm_res["accounts"],
        },
        "agent_forensics": {
            k: {
                "verdict": v["verdict"],
                "responsible_actor": v["responsible_actor"],
                "finding_summary": v["finding_summary"],
            }
            for k, v in agent_results.items()
        },
    }
    out_path = os.path.join(ROOT, "benchmarks", "full_platform_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(full_out, f, indent=2)
    print("Benchmark Summary:")
    for algo, st in carving_eval["summary"].items():
        print(f"  {algo:22s}: {st['recovered']:2d}/{st['total']} ({st['recovery_rate_pct']:5.1f}%) | calls={st['total_calls']:4d} | time={st['total_ms']:7.2f} ms")
    print("Image Forgery Metrics:")
    for fn, m in img_metrics.items():
        print(f"  {fn:24s}: CMFD={str(m['cmfd_detected']):5s} | BAM={m['bam_global']:6.2f} (anom={m['bam_anomalies']:2d}) | Resamp={str(m['resampling_detected']):5s} (peak={m['resampling_peak_ratio']:.2f})")
    print("Agent Verdicts:")
    for fn, v in full_out["agent_forensics"].items():
        print(f"  {fn:34s}: {v['verdict']} -> {v['responsible_actor']}")
    return full_out


if __name__ == "__main__":
    run_full_platform_eval()
