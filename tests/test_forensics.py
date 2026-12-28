"""Comprehensive Unit & Integration Test Suite for OpenForensics Workbench."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensics.evidence import EvidenceVault
from forensics.filesystem import decode_ntfs_data_runs, parse_fat32_image, parse_ntfs_mft
from forensics.carving import (
    analyze_orphaned_jpeg_fragment,
    carve_classic_bgc,
    carve_contiguous,
    carve_fast_bgc,
    carve_out_of_order,
    repair_jpeg_sof0_dimensions,
)
from forensics.image_forensics import full_image_forensic_analysis
from forensics.log_forensics import parse_dormselect_investigation, reconstruct_agent_incident


class TestOpenForensics(unittest.TestCase):
    def test_evidence_vault_integrity(self) -> None:
        vault = EvidenceVault(case_id="TEST-001")
        fat_img = os.path.join(ROOT, "datasets", "filesystem_corpus", "usb_case_fat32.img")
        item = vault.acquire(fat_img, label="USB-72 FAT32 Image")
        ver = item.verify()
        self.assertTrue(ver["integrity_verified"])
        self.assertEqual(ver["expected_sha256"], ver["observed_sha256"])

    def test_fat32_deleted_file_recovery_and_hash_match(self) -> None:
        fs_dir = os.path.join(ROOT, "datasets", "filesystem_corpus")
        with open(os.path.join(fs_dir, "usb_case_fat32.img"), "rb") as f:
            res = parse_fat32_image(f.read())
        with open(os.path.join(fs_dir, "usb_source_report.pdf"), "rb") as f:
            expected_hash = hashlib.sha256(f.read()).hexdigest()
        self.assertTrue(res["valid"])
        self.assertEqual(res["deleted_count"], 2)
        deleted_pdf = [e for e in res["entries"] if e["filename"].endswith(".PDF")][0]
        self.assertTrue(deleted_pdf["is_deleted"])
        self.assertEqual(deleted_pdf["sha256"], expected_hash)

    def test_ntfs_data_runs_and_timestomping(self) -> None:
        # Exact lecture examples from FileSystem.pptx Slides 32 & 33
        r1 = decode_ntfs_data_runs(bytes.fromhex("11 30 10"))
        self.assertEqual(r1[0]["cluster_count"], 0x30)
        self.assertEqual(r1[0]["start_lcn"], 0x10)
        r2 = decode_ntfs_data_runs(bytes.fromhex("32 39 01 C5 FE 0B"))
        self.assertEqual(r2[0]["cluster_count"], 0x139)
        self.assertEqual(r2[0]["start_lcn"], 0x0BFEC5)

        mft_path = os.path.join(ROOT, "datasets", "filesystem_corpus", "ntfs_timestomp.mft")
        with open(mft_path, "rb") as f:
            mft = parse_ntfs_mft(f.read())
        self.assertEqual(mft["total_records_parsed"], 4)
        self.assertGreaterEqual(mft["timestomp_alert_count"], 1)
        flagged = [r for r in mft["records"] if r["timestomp_flagged"]]
        self.assertEqual(flagged[0]["filename"], "exfil_stage.bin")

    def test_carving_all_14_cases_hybrid_oo(self) -> None:
        carve_dir = os.path.join(ROOT, "datasets", "carving_corpus")
        with open(os.path.join(carve_dir, "manifest.json")) as f:
            manifest = json.load(f)
        for item in manifest:
            with open(os.path.join(carve_dir, item["filename"]), "rb") as f:
                disk = f.read()
            res = carve_out_of_order(disk, cluster_size=4096, max_fragments=4, beam_width=6)
            hashes = [c.sha256 for c in res]
            self.assertIn(item["ground_truth_sha256"], hashes, f"Hybrid-OO-BGC missed {item['case_id']}")

    def test_classic_bgc_vs_fast_bgc_on_large_gap(self) -> None:
        carve_dir = os.path.join(ROOT, "datasets", "carving_corpus")
        with open(os.path.join(carve_dir, "06_bifrag_png_g32.raw"), "rb") as f:
            disk = f.read()
        c_classic = carve_classic_bgc(disk, max_gap=64)[0]
        c_fast = carve_fast_bgc(disk, max_gap=64)[0]
        self.assertEqual(c_classic.sha256, c_fast.sha256)
        self.assertLess(c_fast.validation_calls, c_classic.validation_calls)

    def test_jpeg_sof0_repair_and_orphan_probe(self) -> None:
        carve_dir = os.path.join(ROOT, "datasets", "carving_corpus")
        with open(os.path.join(carve_dir, "corrupt_width_sample.jpg"), "rb") as f:
            corrupt = f.read()
        with open(os.path.join(ROOT, "datasets", "image_corpus", "authentic_photo.jpg"), "rb") as f:
            auth = f.read()
        rep = repair_jpeg_sof0_dimensions(corrupt, new_width=128)
        self.assertEqual(rep["patched_sha256"], hashlib.sha256(auth).hexdigest())

        with open(os.path.join(carve_dir, "orphaned_jpeg_scan.bin"), "rb") as f:
            probe = analyze_orphaned_jpeg_fragment(f.read())
        self.assertTrue(probe["likely_orphaned_jpeg_scan"])

    def test_image_forgery_detection(self) -> None:
        img_dir = os.path.join(ROOT, "datasets", "image_corpus")
        with open(os.path.join(img_dir, "authentic_scene.png"), "rb") as f:
            auth = full_image_forensic_analysis(f.read())
        with open(os.path.join(img_dir, "forged_copymove.png"), "rb") as f:
            cm = full_image_forensic_analysis(f.read())
        with open(os.path.join(img_dir, "forged_resampled.png"), "rb") as f:
            rs = full_image_forensic_analysis(f.read())

        self.assertFalse(auth["copy_move"]["forgery_detected"])
        self.assertTrue(cm["copy_move"]["forgery_detected"])
        self.assertTrue(rs["resampling"]["resampling_detected"])

    def test_dormselect_and_agent_forensics(self) -> None:
        log_dir = os.path.join(ROOT, "datasets", "log_corpus")
        with open(os.path.join(log_dir, "dormselect_access.log")) as f:
            acc = f.read()
        with open(os.path.join(log_dir, "dormselect_bodies.csv")) as f:
            bod = f.read()
        with open(os.path.join(log_dir, "dormselect_accounts.csv")) as f:
            accts = f.read()
        with open(os.path.join(log_dir, "dormselect_allocations.csv")) as f:
            alloc = f.read()
        ds = parse_dormselect_investigation(acc, bod, accts, alloc)
        acct_a = [a for a in ds["accounts"] if a["user_id"] == "UID-A"][0]
        acct_b = [a for a in ds["accounts"] if a["user_id"] == "UID-B"][0]
        self.assertEqual(acct_a["automation_verdict"], "STRONG_AUTOMATION_INDICATORS")
        self.assertEqual(acct_a["peak_rps"], 36)
        self.assertEqual(acct_b["automation_verdict"], "CONSISTENT_WITH_MANUAL")

        with open(os.path.join(log_dir, "agent_case_r17.json")) as f:
            r17 = reconstruct_agent_incident(json.load(f))
        self.assertEqual(r17["verdict"], "SUPPORTED_AGENT_CAUSED_LOSS")

        with open(os.path.join(log_dir, "agent_case_r18_assignment2.json")) as f:
            r18 = reconstruct_agent_incident(json.load(f))
        self.assertEqual(r18["verdict"], "REFUTED_CLEANUP_JOB_CAUSED_LOSS")

        with open(os.path.join(log_dir, "agent_case_r18_missing_audit.json")) as f:
            r18_miss = reconstruct_agent_incident(json.load(f))
        self.assertEqual(r18_miss["verdict"], "INSUFFICIENT_EVIDENCE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
