#!/usr/bin/env python3
"""OpenForensics Workbench — Command-Line Interface (CLI).

Usage examples:
    python3 cli.py serve --port 8765
    python3 cli.py hash datasets/filesystem_corpus/usb_case_fat32.img
    python3 cli.py fs --type fat32 datasets/filesystem_corpus/usb_case_fat32.img
    python3 cli.py fs --type ntfs datasets/filesystem_corpus/ntfs_timestomp.mft
    python3 cli.py carve --algo hybrid-oo datasets/carving_corpus/12_oo_trifrag_png.raw
    python3 cli.py image datasets/image_corpus/forged_copymove.png
    python3 cli.py agent datasets/log_corpus/agent_case_r17.json
    python3 cli.py dormselect datasets/log_corpus
    python3 cli.py benchmark
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensics.carving import (
    analyze_orphaned_jpeg_fragment,
    carve_classic_bgc,
    carve_contiguous,
    carve_fast_bgc,
    carve_out_of_order,
    parse_jpeg_markers,
)
from forensics.evidence import compute_hashes
from forensics.filesystem import parse_fat32_image, parse_ntfs_mft
from forensics.image_forensics import full_image_forensic_analysis
from forensics.log_forensics import parse_dormselect_investigation, reconstruct_agent_incident


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="openforensics",
        description="OpenForensics Workbench — Advanced Digital Forensics Multi-Module Platform",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("serve", help="Launch interactive Web Forensic Workbench UI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)

    p_hash = sub.add_parser("hash", help="Compute ISO/IEC 27037 cryptographic integrity hashes")
    p_hash.add_argument("path")

    p_fs = sub.add_parser("fs", help="Inspect FAT32 disk image or NTFS $MFT binary")
    p_fs.add_argument("--type", choices=["fat32", "ntfs"], required=True)
    p_fs.add_argument("path")

    p_carve = sub.add_parser("carve", help="Carve files from raw disk image")
    p_carve.add_argument("--algo", choices=["contiguous", "bgc", "fast-bgc", "hybrid-oo", "all"], default="hybrid-oo")
    p_carve.add_argument("--cluster-size", type=int, default=4096)
    p_carve.add_argument("--out-dir", default=None, help="Optional directory to write recovered files")
    p_carve.add_argument("path")

    p_jpg = sub.add_parser("jpeg-probe", help="Inspect JPEG markers or probe orphaned JPEG scan fragment")
    p_jpg.add_argument("--orphan", action="store_true")
    p_jpg.add_argument("path")

    p_img = sub.add_parser("image", help="Run passive-blind image forgery detection (CMFD, BAM, Resampling)")
    p_img.add_argument("path")

    p_agent = sub.add_parser("agent", help="Reconstruct AI Agent incident JSON log bundle")
    p_agent.add_argument("path")

    p_ds = sub.add_parser("dormselect", help="Analyze DormSelect traffic & room-allocation logs directory")
    p_ds.add_argument("log_dir")

    sub.add_parser("benchmark", help="Run full 14-case fragmentation carving & platform benchmark")

    args = parser.parse_args()

    if args.cmd == "serve":
        from forensics.web_server import run_server

        run_server(host=args.host, port=args.port)
    elif args.cmd == "hash":
        print(json.dumps(compute_hashes(args.path), indent=2))
    elif args.cmd == "fs":
        with open(args.path, "rb") as f:
            raw = f.read()
        res = parse_fat32_image(raw) if args.type == "fat32" else parse_ntfs_mft(raw)
        print(json.dumps(res, indent=2))
    elif args.cmd == "carve":
        with open(args.path, "rb") as f:
            raw = f.read()
        runners = {
            "contiguous": lambda b: carve_contiguous(b, args.cluster_size),
            "bgc": lambda b: carve_classic_bgc(b, args.cluster_size),
            "fast-bgc": lambda b: carve_fast_bgc(b, args.cluster_size),
            "hybrid-oo": lambda b: carve_out_of_order(b, args.cluster_size),
        }
        chosen = list(runners.keys()) if args.algo == "all" else [args.algo]
        out = {}
        for name in chosen:
            carved = runners[name](raw)
            out[name] = [c.to_summary() for c in carved]
            if args.out_dir:
                os.makedirs(args.out_dir, exist_ok=True)
                for idx, c in enumerate(carved):
                    fn = os.path.join(args.out_dir, f"{name}_{idx+1}.{c.file_type}")
                    with open(fn, "wb") as wf:
                        wf.write(c.data)
        print(json.dumps(out, indent=2))
    elif args.cmd == "jpeg-probe":
        with open(args.path, "rb") as f:
            raw = f.read()
        res = analyze_orphaned_jpeg_fragment(raw) if args.orphan else parse_jpeg_markers(raw)
        print(json.dumps(res, indent=2))
    elif args.cmd == "image":
        with open(args.path, "rb") as f:
            res = full_image_forensic_analysis(f.read())
        # Omit large base64 payloads in CLI JSON output
        res.pop("source_png_base64", None)
        res["copy_move"].pop("overlay_png_base64", None)
        res["jpeg_bam"].pop("heatmap_png_base64", None)
        print(json.dumps(res, indent=2))
    elif args.cmd == "agent":
        with open(args.path, "r", encoding="utf-8") as f:
            res = reconstruct_agent_incident(json.load(f))
        print(json.dumps(res, indent=2))
    elif args.cmd == "dormselect":
        with open(os.path.join(args.log_dir, "dormselect_access.log")) as f:
            acc = f.read()
        with open(os.path.join(args.log_dir, "dormselect_bodies.csv")) as f:
            bod = f.read()
        with open(os.path.join(args.log_dir, "dormselect_accounts.csv")) as f:
            accts = f.read()
        with open(os.path.join(args.log_dir, "dormselect_allocations.csv")) as f:
            alloc = f.read()
        print(json.dumps(parse_dormselect_investigation(acc, bod, accts, alloc), indent=2))
    elif args.cmd == "benchmark":
        from benchmarks.run_assignment3_eval import run_full_platform_eval

        run_full_platform_eval()


if __name__ == "__main__":
    main()
