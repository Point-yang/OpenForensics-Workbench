"""Deterministic Synthetic Forensic Dataset Generator.

Generates authentic, bit-reproducible forensic test media across all four
course domains:
  1. File Systems: FAT32 deleted-file USB image + NTFS $MFT with Timestomping & Data Runs
  2. File Carving: 14 raw disk images (contiguous, in-order gaps G=1..32,
     out-of-order reverse bi-frag, 3-frag and 4-frag scrambled PNG/ZIP/BMP) +
     corrupt-SOF0 JPEG & orphaned JPEG scan fragment
  3. Passive Image Forgery: Authentic, Copy-Move forged, Resampled, and
     locally smoothed JPEG (BAM anomaly) images
  4. Network Traffic & AI Agent Logs: DormSelect room-selection logs +
     R17 (committed), R18 (rolled-back vs cleanup job), and R18-missing-audit cases.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import math
import os
import random
import struct
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensics.filesystem import iso_to_filetime
from forensics.image_forensics import RGBImage, encode_bmp, encode_png, load_image_bytes
from forensics.carving import parse_jpeg_markers


OUT_DIR = os.path.join(ROOT, "datasets")


# ---------------------------------------------------------------------------
# 1. File System Datasets (FAT32 USB Image & NTFS $MFT Binary)
# ---------------------------------------------------------------------------

def _pack_dos_time(h: int, m: int, s: int) -> int:
    return ((h & 0x1F) << 11) | ((m & 0x3F) << 5) | ((s // 2) & 0x1F)


def _pack_dos_date(y: int, mo: int, d: int) -> int:
    return (((y - 1980) & 0x7F) << 9) | ((mo & 0x0F) << 5) | (d & 0x1F)


def generate_fat32_usb_image(out_path: str) -> dict:
    """Create a realistic 256 KB FAT32 USB image with active and deleted (0xE5) files."""
    bps = 512
    spc = 2  # 1024 bytes per cluster
    cluster_size = bps * spc
    reserved = 32
    num_fats = 2
    fat_sectors = 8
    total_sectors = 512  # 256 KB

    img = bytearray(total_sectors * bps)

    # DBR (sector 0)
    img[0:3] = b"\xEB\x58\x90"
    img[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHB", img, 11, bps, spc, reserved, num_fats)
    struct.pack_into("<I", img, 32, total_sectors)
    struct.pack_into("<I", img, 36, fat_sectors)
    struct.pack_into("<I", img, 44, 2)  # root cluster = 2
    img[71:82] = b"USB_CASE_72"
    img[82:90] = b"FAT32   "
    struct.pack_into("<H", img, 510, 0xAA55)

    fat1_off = reserved * bps
    fat2_off = (reserved + fat_sectors) * bps
    data_off = (reserved + num_fats * fat_sectors) * bps

    def set_fat(cluster: int, val: int) -> None:
        struct.pack_into("<I", img, fat1_off + cluster * 4, val)
        struct.pack_into("<I", img, fat2_off + cluster * 4, val)

    def write_cluster(cluster: int, payload: bytes) -> None:
        off = data_off + (cluster - 2) * cluster_size
        img[off : off + len(payload)] = payload

    # Reserved FAT entries 0, 1, and Root Dir cluster 2
    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)

    # File 1: ACTIVE README.TXT at cluster 3
    readme_bytes = (
        b"Company ABC Internal USB Media (Device ID: USB-72)\r\n"
        b"Authorized Project Notes - Public Summary Only.\r\n"
    )
    set_fat(3, 0x0FFFFFFF)
    write_cluster(3, readme_bytes)

    # File 2: DELETED REPORT.PDF (clusters 4-5, FAT zeroed upon delete, content intact!)
    report_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length 120 >> stream\n"
        b"CONFIDENTIAL TRADE SECRET - AUTONOMOUS POWERTRAIN SPEC REV-9\n"
        b"Project Titan Prototype Schematic Reference #TS-2026-0847\n"
        b"endstream endobj\n"
        + b"% " + (b"FORENSIC_PAYLOAD_PADDING_" * 42) + b"\n"
        b"%%EOF\n"
    )
    # Write across clusters 4 and 5, leave FAT[4]=0 and FAT[5]=0 (deleted!)
    write_cluster(4, report_pdf[:cluster_size])
    write_cluster(5, report_pdf[cluster_size:])

    # File 3: DELETED SECRET.TXT at cluster 7 (FAT zeroed upon delete)
    secret_txt = (
        b"Transfer checklist:\r\n"
        b"1. Export report.pdf from intranet workstation at 08:47.\r\n"
        b"2. Delete copy from USB-72 before exit inspection.\r\n"
    )
    write_cluster(7, secret_txt)

    # Build Root FDT in cluster 2
    fdt = bytearray(cluster_size)

    def write_fdt_entry(slot: int, name8: bytes, ext3: bytes, attr: int, start_cl: int, size: int, dt: tuple) -> None:
        off = slot * 32
        y, mo, d, h, mi, s = dt
        t_val = _pack_dos_time(h, mi, s)
        d_val = _pack_dos_date(y, mo, d)
        fdt[off : off + 8] = name8
        fdt[off + 8 : off + 11] = ext3
        fdt[off + 11] = attr
        struct.pack_into(
            "<HHHHHHHI",
            fdt,
            off + 14,
            t_val,
            d_val,
            d_val,
            (start_cl >> 16) & 0xFFFF,
            t_val,
            d_val,
            start_cl & 0xFFFF,
            size,
        )

    write_fdt_entry(0, b"README  ", b"TXT", 0x20, 3, len(readme_bytes), (2026, 10, 17, 8, 10, 0))
    # Deleted entries have first byte replaced with 0xE5 (Slide 18)
    write_fdt_entry(1, b"\xE5EPORT  ", b"PDF", 0x20, 4, len(report_pdf), (2026, 10, 17, 8, 47, 22))
    write_fdt_entry(2, b"\xE5ECRET  ", b"TXT", 0x20, 7, len(secret_txt), (2026, 10, 17, 8, 49, 10))
    write_cluster(2, bytes(fdt))

    with open(out_path, "wb") as f:
        f.write(img)

    # Also save ground-truth source report.pdf for hash matching verification (Slide 29)
    gt_pdf = os.path.join(os.path.dirname(out_path), "usb_source_report.pdf")
    with open(gt_pdf, "wb") as f:
        f.write(report_pdf)

    return {
        "image": os.path.basename(out_path),
        "ground_truth_report_sha256": hashlib.sha256(report_pdf).hexdigest(),
        "ground_truth_secret_sha256": hashlib.sha256(secret_txt).hexdigest(),
    }


def _build_mft_record(
    rec_num: int,
    filename: str,
    in_use: bool,
    si_times: tuple,
    fn_times: tuple,
    resident_data: bytes = None,
    non_resident_runs: bytes = None,
    non_resident_end_vcn: int = 0,
    non_resident_size: int = 0,
    ads_stream: tuple = None,
) -> bytes:
    """Build a valid 1024-byte NTFS $MFT FILE record with USA Fixup."""
    rec = bytearray(1024)
    rec[0:4] = b"FILE"
    usa_off = 0x30
    usa_cnt = 3
    first_attr = 0x38
    flags = 0x01 if in_use else 0x00

    pos = first_attr

    def add_resident_attr(atype: int, content: bytes, name: str = "") -> None:
        nonlocal pos
        name_bytes = name.encode("utf-16-le")
        name_off = 24
        content_off = (name_off + len(name_bytes) + 7) & ~7
        total_len = (content_off + len(content) + 7) & ~7
        struct.pack_into("<IIBBHHH", rec, pos, atype, total_len, 0, len(name), name_off, 0, 1)
        struct.pack_into("<IH", rec, pos + 16, len(content), content_off)
        if name_bytes:
            rec[pos + name_off : pos + name_off + len(name_bytes)] = name_bytes
        rec[pos + content_off : pos + content_off + len(content)] = content
        pos += total_len

    def add_nonresident_attr(atype: int, runs: bytes, end_vcn: int, real_size: int) -> None:
        nonlocal pos
        run_off = 64
        total_len = (run_off + len(runs) + 1 + 7) & ~7
        alloc_sz = ((real_size + 4095) // 4096) * 4096
        struct.pack_into("<IIBBHHH", rec, pos, atype, total_len, 1, 0, 0, 0, 2)
        struct.pack_into("<QQHHIQQQ", rec, pos + 16, 0, end_vcn, run_off, 0, 0, alloc_sz, real_size, real_size)
        rec[pos + run_off : pos + run_off + len(runs)] = runs
        rec[pos + run_off + len(runs)] = 0x00
        pos += total_len

    # 0x10 $STANDARD_INFORMATION
    si_body = struct.pack("<QQQQI", si_times[0], si_times[1], si_times[2], si_times[3], 0x20) + b"\x00" * 12
    add_resident_attr(0x10, si_body)

    # 0x30 $FILE_NAME
    fname_utf16 = filename.encode("utf-16-le")
    real_sz = len(resident_data) if resident_data is not None else non_resident_size
    alloc_sz = ((real_sz + 4095) // 4096) * 4096 if real_sz else 0
    fn_body = (
        struct.pack("<QQQQQQQIIBB", 5, fn_times[0], fn_times[1], fn_times[2], fn_times[3], alloc_sz, real_sz, 0x20, 0, len(filename), 1)
        + fname_utf16
    )
    add_resident_attr(0x30, fn_body)

    # 0x80 $DATA
    if resident_data is not None:
        add_resident_attr(0x80, resident_data)
    if non_resident_runs is not None:
        add_nonresident_attr(0x80, non_resident_runs, non_resident_end_vcn, non_resident_size)
    if ads_stream is not None:
        add_resident_attr(0x80, ads_stream[1], name=ads_stream[0])

    # End marker 0xFFFFFFFF
    struct.pack_into("<I", rec, pos, 0xFFFFFFFF)
    used_size = pos + 8

    # Header
    struct.pack_into("<HHQHHHHII", rec, 4, usa_off, usa_cnt, 0x00102030, 1, 1, first_attr, flags, used_size, 1024)
    struct.pack_into("<I", rec, 44, rec_num)

    # Apply valid Fixup / USA (usn = 0x0007)
    usn = b"\x07\x00"
    rec[usa_off : usa_off + 2] = usn
    rec[usa_off + 2 : usa_off + 4] = rec[510:512]
    rec[usa_off + 4 : usa_off + 6] = rec[1022:1024]
    rec[510:512] = usn
    rec[1022:1024] = usn
    return bytes(rec)


def generate_ntfs_mft(out_path: str) -> dict:
    """Create synthetic NTFS $MFT binary featuring normal, timestomped, deleted, and ADS records."""
    t_normal = iso_to_filetime(datetime.datetime(2026, 7, 14, 15, 30, 12, 412000, tzinfo=datetime.timezone.utc))
    t_real = iso_to_filetime(datetime.datetime(2026, 7, 14, 23, 12, 44, 382194, tzinfo=datetime.timezone.utc))
    t_backdated = iso_to_filetime(datetime.datetime(2026, 1, 15, 8, 0, 0, 0, tzinfo=datetime.timezone.utc))
    t_del = iso_to_filetime(datetime.datetime(2026, 7, 15, 1, 5, 33, 105000, tzinfo=datetime.timezone.utc))

    rec0 = _build_mft_record(
        rec_num=40,
        filename="quarterly_summary.txt",
        in_use=True,
        si_times=(t_normal, t_normal, t_normal, t_normal),
        fn_times=(t_normal, t_normal, t_normal, t_normal),
        resident_data=b"Q2 2026 Operations Summary: All baseline metrics within expected range.",
    )
    # Timestomped file with lecture Slide 32 Data Run: 11 30 10 (48 clusters @ LCN 16)
    rec1 = _build_mft_record(
        rec_num=41,
        filename="exfil_stage.bin",
        in_use=True,
        si_times=(t_backdated, t_backdated, t_real, t_backdated),
        fn_times=(t_real, t_real, t_real, t_real),
        non_resident_runs=bytes.fromhex("11 30 10"),
        non_resident_end_vcn=0x2F,
        non_resident_size=48 * 4096,
    )
    # Deleted file with lecture Slide 33 Data Run: 32 39 01 C5 FE 0B (0x139 clusters @ LCN 0x0BFEC5)
    rec2 = _build_mft_record(
        rec_num=42,
        filename="deleted_blueprint.cad",
        in_use=False,
        si_times=(t_del, t_del, t_del, t_del),
        fn_times=(t_del, t_del, t_del, t_del),
        non_resident_runs=bytes.fromhex("32 39 01 C5 FE 0B"),
        non_resident_end_vcn=0x138,
        non_resident_size=0x139 * 4096,
    )
    # File with Alternate Data Stream (ADS)
    rec3 = _build_mft_record(
        rec_num=43,
        filename="cover_note.txt",
        in_use=True,
        si_times=(t_normal, t_normal, t_normal, t_normal),
        fn_times=(t_normal, t_normal, t_normal, t_normal),
        resident_data=b"Meeting agenda for Monday morning.",
        ads_stream=("hidden_payload", b"EXFIL_ENDPOINT=198.51.100.42:8443;TOKEN=eyJhbGciOi..."),
    )

    with open(out_path, "wb") as f:
        f.write(rec0 + rec1 + rec2 + rec3)
    return {"mft_file": os.path.basename(out_path), "records": 4}


# ---------------------------------------------------------------------------
# 2. Procedural Rich Images & Forgery Corpus
# ---------------------------------------------------------------------------

def _make_rich_scene(width: int = 128, height: int = 128, seed: int = 42) -> RGBImage:
    """Create a rich synthetic photographic-like RGB test image with textures & landmarks."""
    rng = random.Random(seed)
    pixels = []
    for y in range(height):
        row = []
        for x in range(width):
            # Sky-to-ground gradient + smooth hills + procedural micro-texture
            r = int(45 + 140 * (y / height) + 22 * math.sin(x * 0.11) * math.cos(y * 0.09))
            g = int(75 + 115 * (1.0 - abs(y / height - 0.55)) + 18 * math.cos((x + y) * 0.08))
            b = int(165 - 95 * (y / height) + 20 * math.sin(x * 0.07 - y * 0.06))
            # Subtle sensor-like noise
            n = rng.randint(-4, 4)
            row.append((max(0, min(255, r + n)), max(0, min(255, g + n)), max(0, min(255, b + n))))
        pixels.append(row)

    # Add distinct textured geometric landmark (target for copy-move forgery) at (18..46, 20..48)
    for y in range(20, min(height, 48)):
        for x in range(18, min(width, 46)):
            dx, dy = x - 32, y - 34
            dist = math.hypot(dx, dy)
            if dist <= 13:
                ring = int(38 * math.sin(dist * 0.9) + 28 * math.cos(dx * 0.5))
                r = max(0, min(255, 195 + ring))
                g = max(0, min(255, 92 - ring // 2))
                b = max(0, min(255, 68 + (dx * 3)))
                pixels[y][x] = (r, g, b)

    # Add a second non-repeating asymmetric triangular landmark at bottom-left (16..48, 84..114)
    if height >= 114 and width >= 48:
        for y in range(84, 114):
            for x in range(16, 48):
                if (x - 16) + (y - 84) < 30:
                    pixels[y][x] = (
                        min(255, 80 + (x - 16) * 4),
                        min(255, 110 + (y - 84) * 3),
                        max(0, 190 - (x - 16) * 3),
                    )

    return RGBImage(width, height, pixels)


def generate_image_corpus(img_dir: str) -> dict:
    os.makedirs(img_dir, exist_ok=True)
    auth = _make_rich_scene(128, 128, seed=42)
    auth_png_path = os.path.join(img_dir, "authentic_scene.png")
    with open(auth_png_path, "wb") as f:
        f.write(encode_png(auth))

    # 1. Copy-Move forged image: clone landmark (18..46, 20..48) -> (+52, +36) => (70..98, 56..84)
    cm = auth.copy()
    for dy in range(28):
        for dx in range(28):
            cm.pixels[56 + dy][70 + dx] = auth.pixels[20 + dy][18 + dx]
    cm_path = os.path.join(img_dir, "forged_copymove.png")
    with open(cm_path, "wb") as f:
        f.write(encode_png(cm))

    # 2. Resampled image (bilinear 2x horizontal upsampling of 64px crop -> 128px, Slide 35!)
    rs_pixels = []
    for y in range(128):
        row = []
        for x in range(128):
            sx = x * 0.5
            x0 = int(math.floor(sx))
            x1 = min(127, x0 + 1)
            alpha = sx - x0
            p0 = auth.pixels[y][x0]
            p1 = auth.pixels[y][x1]
            row.append(
                (
                    int(round((1 - alpha) * p0[0] + alpha * p1[0])),
                    int(round((1 - alpha) * p0[1] + alpha * p1[1])),
                    int(round((1 - alpha) * p0[2] + alpha * p1[2])),
                )
            )
        rs_pixels.append(row)
    rs_img = RGBImage(128, 128, rs_pixels)
    rs_path = os.path.join(img_dir, "forged_resampled.png")
    with open(rs_path, "wb") as f:
        f.write(encode_png(rs_img))

    # 3. Authentic JPEG (via macOS sips) + Locally Retouched / Smoothed JPEG BAM Forgery (Slide 54)
    auth_jpg_path = os.path.join(img_dir, "authentic_photo.jpg")
    subprocess.run(
        ["sips", "-s", "format", "jpeg", "-s", "formatOptions", "55", auth_png_path, "--out", auth_jpg_path],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(auth_jpg_path, "rb") as f:
        jpg_decoded, _ = load_image_bytes(f.read())

    # Simulate local retouching / unaligned splicing (40..88, 40..88) breaking the 8x8 JPEG DCT quantization grid (Slide 54)
    tampered_bam = jpg_decoded.copy()
    rng_bam = random.Random(77)
    for y in range(40, 88):
        for x in range(40, 88):
            # Shift source by (+3, +3) breaking the 8x8 block grid + subtle contrast/skin retouch
            r, g, b = jpg_decoded.pixels[y + 3][x + 3]
            jitter = rng_bam.randint(-6, 6)
            tampered_bam.pixels[y][x] = (
                max(0, min(255, int(r * 1.08 + 10 + jitter))),
                max(0, min(255, int(g * 1.04 + 6 + jitter))),
                max(0, min(255, int(b * 0.96 + jitter))),
            )
    bam_path = os.path.join(img_dir, "forged_bam_smoothed.png")
    with open(bam_path, "wb") as f:
        f.write(encode_png(tampered_bam))

    return {
        "authentic_png": auth_png_path,
        "copymove_png": cm_path,
        "resampled_png": rs_path,
        "authentic_jpg": auth_jpg_path,
        "bam_smoothed_png": bam_path,
    }


# ---------------------------------------------------------------------------
# 3. Fragmentation Gap Carving Benchmark Corpus (14 Raw Disk Images + JPEG Lab)
# ---------------------------------------------------------------------------

def _make_sample_png(seed: int = 101, size: int = 120) -> bytes:
    """Create a multi-cluster (~20 KB) photographic-like PNG compressed via Dynamic Huffman + LZ77."""
    img = _make_rich_scene(size, size, seed=seed)
    return encode_png(img)


def _make_sample_zip(seed: int = 202) -> bytes:
    """Create a multi-cluster (~15 KB compressed) genuine Dynamic-Huffman DEFLATE ZIP archive."""
    rng = random.Random(seed)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        # Structured realistic forensic log & telemetry records (~48 KB raw -> ~15 KB Dynamic Huffman!)
        lines = []
        actions = ["LOGIN", "QUERY", "DOWNLOAD", "EXPORT", "USB_MOUNT", "AUDIT_CHECK", "SYNC_NODE"]
        hosts = ["gw-east-01", "app-node-04", "db-prod-02", "workstation-19", "edge-cdn-07"]
        for i in range(720):
            ts = f"2026-07-15T{9 + (i // 360):02d}:{(i // 6) % 60:02d}:{(i * 7) % 60:02d}.{rng.randint(100,999)}Z"
            act = actions[rng.randint(0, len(actions) - 1)]
            host = hosts[rng.randint(0, len(hosts) - 1)]
            tok = f"{rng.getrandbits(48):012x}"
            lines.append(
                f"{ts} host={host} seq={i:04d} event={act} session={tok} "
                f"bytes={rng.randint(128, 65536)} latency_ms={rng.uniform(0.8, 45.0):.2f} status=200"
            )
        zf.writestr("forensic_telemetry.log", "\n".join(lines))
        zf.writestr(
            "manifest.txt",
            "Case: UESTC-DF-2026\nArtifact: Multi-fragment ZIP benchmark sample\nIntegrity: CRC-32 verified.\n",
        )
    return buf.getvalue()


def _make_sample_bmp(seed: int = 303, w: int = 72, h: int = 72) -> bytes:
    """Create a smooth, structured 24-bit BMP (~15.6 KB, 4 clusters) ideal for MED continuity carving."""
    img = _make_rich_scene(w, h, seed=seed)
    return encode_bmp(img)


def _pad_clusters(data: bytes, cluster_size: int = 4096) -> list:
    n = (len(data) + cluster_size - 1) // cluster_size
    out = []
    for i in range(n):
        c = data[i * cluster_size : (i + 1) * cluster_size]
        if len(c) < cluster_size:
            c = c + b"\x00" * (cluster_size - len(c))
        out.append(c)
    return out


def _noise_cluster(seed: int, cluster_size: int = 4096, mode: str = "binary") -> bytes:
    rng = random.Random(seed)
    if mode == "zero":
        return b"\x00" * cluster_size
    if mode == "text":
        base = f"[FOREIGN_LOG_BLOCK_{seed}] 2026-07-15T09:12:00Z INFO routine background telemetry.\n".encode("ascii")
        return (base * (cluster_size // len(base) + 1))[:cluster_size]
    # High-entropy non-matching binary data (hardest decoy!)
    raw = bytearray(rng.getrandbits(8) for _ in range(cluster_size))
    # Ensure noise never accidentally mimics a known header/footer magic
    raw[0:8] = b"NOISEBLK"
    return bytes(raw)


def generate_carving_corpus(carve_dir: str, auth_jpg_path: str, cluster_size: int = 4096) -> dict:
    os.makedirs(carve_dir, exist_ok=True)
    png_bytes = _make_sample_png(seed=101, size=120)  # ~20 KB compressed => 5 clusters
    zip_bytes = _make_sample_zip(seed=202)            # ~16 KB compressed => 4-5 clusters
    bmp_bytes = _make_sample_bmp(seed=303, w=72, h=72)  # 15606 B => 4 clusters

    png_cls = _pad_clusters(png_bytes, cluster_size)
    zip_cls = _pad_clusters(zip_bytes, cluster_size)
    bmp_cls = _pad_clusters(bmp_bytes, cluster_size)

    # Ensure each test file spans at least 4 clusters so 2, 3, and 4-fragment tests are rich!
    assert len(png_cls) >= 4, f"PNG clusters={len(png_cls)}"
    assert len(zip_cls) >= 4, f"ZIP clusters={len(zip_cls)}"
    assert len(bmp_cls) >= 4, f"BMP clusters={len(bmp_cls)}"

    manifest = []

    def write_case(
        case_id: str,
        ftype: str,
        gt_bytes: bytes,
        topology: str,
        gap_size: int,
        frag_count: int,
        is_oo: bool,
        disk_clusters: list,
        gt_seq: list,
    ) -> None:
        fname = f"{case_id}.raw"
        fpath = os.path.join(carve_dir, fname)
        with open(fpath, "wb") as f:
            f.write(b"".join(disk_clusters))
        manifest.append(
            {
                "case_id": case_id,
                "filename": fname,
                "file_type": ftype,
                "topology": topology,
                "gap_size": gap_size,
                "fragment_count": frag_count,
                "is_out_of_order": is_oo,
                "total_disk_clusters": len(disk_clusters),
                "ground_truth_seq": gt_seq,
                "ground_truth_size": len(gt_bytes),
                "ground_truth_sha256": hashlib.sha256(gt_bytes).hexdigest(),
            }
        )

    # Case 01: Contiguous PNG (baseline)
    c_lead = [_noise_cluster(10, cluster_size, "text")]
    c_tail = [_noise_cluster(11, cluster_size, "zero")]
    write_case(
        "01_contiguous_png", "png", png_bytes, "Contiguous (k=1, G=0)", 0, 1, False,
        c_lead + png_cls + c_tail, list(range(1, 1 + len(png_cls)))
    )

    # Cases 02-06: In-Order Bi-Fragmented PNG across varying Gap Sizes G = 1, 4, 8, 16, 32
    split = 2  # frag1 = png_cls[:2], frag2 = png_cls[2:]
    for idx, G in enumerate((1, 4, 8, 16, 32), start=2):
        gap_blocks = [_noise_cluster(100 * idx + g, cluster_size, "binary" if g % 2 == 0 else "text") for g in range(G)]
        disk = [_noise_cluster(20 + idx, cluster_size, "text")] + png_cls[:split] + gap_blocks + png_cls[split:] + [_noise_cluster(999, cluster_size, "zero")]
        gt_seq = list(range(1, 1 + split)) + list(range(1 + split + G, 1 + split + G + len(png_cls) - split))
        write_case(
            f"{idx:02d}_bifrag_png_g{G}", "png", png_bytes, f"In-Order Bi-Frag (G={G})", G, 2, False, disk, gt_seq
        )

    # Case 07: In-Order Bi-Fragmented ZIP (G=6)
    gap_zip = [_noise_cluster(700 + g, cluster_size, "binary") for g in range(6)]
    disk_zip = [_noise_cluster(70, cluster_size, "text")] + zip_cls[:2] + gap_zip + zip_cls[2:]
    write_case(
        "07_bifrag_zip_g6", "zip", zip_bytes, "In-Order Bi-Frag (G=6)", 6, 2, False,
        disk_zip, [1, 2] + list(range(9, 9 + len(zip_cls) - 2))
    )

    # Case 08: In-Order Bi-Fragmented BMP (G=4)
    gap_bmp = [_noise_cluster(800 + g, cluster_size, "binary") for g in range(4)]
    disk_bmp = [_noise_cluster(80, cluster_size, "text")] + bmp_cls[:2] + gap_bmp + bmp_cls[2:] + [_noise_cluster(81, cluster_size, "zero")]
    write_case(
        "08_bifrag_bmp_g4", "bmp", bmp_bytes, "In-Order Bi-Frag (G=4)", 4, 2, False,
        disk_bmp, [1, 2] + list(range(7, 7 + len(bmp_cls) - 2))
    )

    # Case 09: OUT-OF-ORDER Reverse Bi-Fragmented PNG (frag2 sits BEFORE frag1: s2 < s1!)
    gap_oo1 = [_noise_cluster(900 + g, cluster_size, "binary") for g in range(3)]
    # Layout: [noise, frag2..., gap(3), frag1..., noise]
    f2_len = len(png_cls) - 2
    disk_oo_png = [_noise_cluster(90, cluster_size, "text")] + png_cls[2:] + gap_oo1 + png_cls[:2] + [_noise_cluster(91, cluster_size, "zero")]
    s1_idx = 1 + f2_len + 3
    write_case(
        "09_oo_bifrag_png_rev", "png", png_bytes, "Out-of-Order Reverse Bi-Frag (s2 < s1)", 3, 2, True,
        disk_oo_png, [s1_idx, s1_idx + 1] + list(range(1, 1 + f2_len))
    )

    # Case 10: OUT-OF-ORDER Reverse Bi-Fragmented ZIP (s2 < s1)
    gap_oo2 = [_noise_cluster(1000 + g, cluster_size, "binary") for g in range(4)]
    f2z_len = len(zip_cls) - 2
    disk_oo_zip = [_noise_cluster(92, cluster_size, "text")] + zip_cls[2:] + gap_oo2 + zip_cls[:2]
    s1z_idx = 1 + f2z_len + 4
    write_case(
        "10_oo_bifrag_zip_rev", "zip", zip_bytes, "Out-of-Order Reverse Bi-Frag (s2 < s1)", 4, 2, True,
        disk_oo_zip, [s1z_idx, s1z_idx + 1] + list(range(1, 1 + f2z_len))
    )

    # Case 11: OUT-OF-ORDER Reverse Bi-Fragmented BMP (s2 < s1)
    gap_oo3 = [_noise_cluster(1100 + g, cluster_size, "binary") for g in range(3)]
    f2b_len = len(bmp_cls) - 2
    disk_oo_bmp = [_noise_cluster(94, cluster_size, "text")] + bmp_cls[2:] + gap_oo3 + bmp_cls[:2]
    s1b_idx = 1 + f2b_len + 3
    write_case(
        "11_oo_bifrag_bmp_rev", "bmp", bmp_bytes, "Out-of-Order Reverse Bi-Frag (s2 < s1)", 3, 2, True,
        disk_oo_bmp, [s1b_idx, s1b_idx + 1] + list(range(1, 1 + f2b_len))
    )

    # Case 12: 3-Fragment Arbitrary Out-of-Order PNG (frag2, noise, frag3(footer), noise, frag1(header))
    # Split png_cls (4+ clusters) into 3 parts: [0], [1..2], [3..]
    p1, p2, p3 = png_cls[:1], png_cls[1:3], png_cls[3:]
    disk_3png = (
        [_noise_cluster(1201, cluster_size, "text")]
        + p2
        + [_noise_cluster(1202, cluster_size, "binary"), _noise_cluster(1203, cluster_size, "binary")]
        + p3
        + [_noise_cluster(1204, cluster_size, "text")]
        + p1
        + [_noise_cluster(1205, cluster_size, "zero")]
    )
    idx_p2 = list(range(1, 1 + len(p2)))
    idx_p3 = list(range(1 + len(p2) + 2, 1 + len(p2) + 2 + len(p3)))
    idx_p1 = list(range(1 + len(p2) + 2 + len(p3) + 1, 1 + len(p2) + 2 + len(p3) + 1 + len(p1)))
    write_case(
        "12_oo_trifrag_png", "png", png_bytes, "Out-of-Order 3-Fragment (k=3)", 3, 3, True,
        disk_3png, idx_p1 + idx_p2 + idx_p3
    )

    # Case 13: 4-Fragment Arbitrary Out-of-Order ZIP (each cluster scattered out-of-order!)
    z0, z1, z2, z3 = [zip_cls[0]], [zip_cls[1]], [zip_cls[2]], zip_cls[3:]
    disk_4zip = (
        [_noise_cluster(1301, cluster_size, "binary")]
        + z2
        + [_noise_cluster(1302, cluster_size, "text")]
        + z0
        + [_noise_cluster(1303, cluster_size, "binary")]
        + z3
        + [_noise_cluster(1304, cluster_size, "binary")]
        + z1
    )
    i_z2 = [1]
    i_z0 = [3]
    i_z3 = list(range(5, 5 + len(z3)))
    i_z1 = [5 + len(z3) + 1]
    write_case(
        "13_oo_quadfrag_zip", "zip", zip_bytes, "Out-of-Order 4-Fragment (k=4)", 4, 4, True,
        disk_4zip, i_z0 + i_z1 + i_z2 + i_z3
    )

    # Case 14: 3-Fragment Arbitrary Out-of-Order BMP (MED Graph Beam Search test!)
    b1, b2, b3 = bmp_cls[:1], bmp_cls[1:3], bmp_cls[3:]
    disk_3bmp = (
        [_noise_cluster(1401, cluster_size, "text")]
        + b3
        + [_noise_cluster(1402, cluster_size, "binary")]
        + b1
        + [_noise_cluster(1403, cluster_size, "binary")]
        + b2
    )
    i_b3 = list(range(1, 1 + len(b3)))
    i_b1 = [1 + len(b3) + 1]
    i_b2 = list(range(1 + len(b3) + 1 + 2, 1 + len(b3) + 1 + 2 + len(b2)))
    write_case(
        "14_oo_trifrag_bmp", "bmp", bmp_bytes, "Out-of-Order 3-Fragment (k=3)", 2, 3, True,
        disk_3bmp, i_b1 + i_b2 + i_b3
    )

    # Bonus JPEG artifacts: Corrupt-SOF0-Width JPEG (Slide 18) + Orphaned JPEG Entropy Fragment (Uzun 2015)
    with open(auth_jpg_path, "rb") as f:
        jpg_bytes = f.read()
    jinfo = parse_jpeg_markers(jpg_bytes)
    corrupt_jpg = bytearray(jpg_bytes)
    if jinfo.get("sof_offset") is not None:
        # Corrupt width from 128 (0x0080) -> 112 (0x0070) causing classic slanted striping!
        struct.pack_into(">H", corrupt_jpg, jinfo["sof_offset"] + 7, 112)
    with open(os.path.join(carve_dir, "corrupt_width_sample.jpg"), "wb") as f:
        f.write(corrupt_jpg)

    # Orphaned JPEG entropy-coded scan slice (header overwritten, middle of SOS stream)
    sos_off = jinfo.get("sos_offset", 600)
    eoi_off = jinfo.get("eoi_offset", len(jpg_bytes) - 2)
    orphan_slice = jpg_bytes[sos_off + 64 : max(sos_off + 256, eoi_off - 32)]
    with open(os.path.join(carve_dir, "orphaned_jpeg_scan.bin"), "wb") as f:
        f.write(orphan_slice)

    with open(os.path.join(carve_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return {"cases": len(manifest), "manifest_path": os.path.join(carve_dir, "manifest.json")}


# ---------------------------------------------------------------------------
# 4. Network Traffic (DormSelect) & AI Agent Forensics Datasets
# ---------------------------------------------------------------------------

def generate_log_corpus(log_dir: str) -> dict:
    os.makedirs(log_dir, exist_ok=True)

    # --- A. DormSelect Room Selection Case (Chapter 2) ---
    gw_lines = []
    body_lines = ["timestamp,xff_ip,source_addr,http_body"]

    # Account A: 36 requests in single second 09:32:12 across 25 distinct bedIds (exact Slide 19-21 pattern!)
    beds_25 = [46950 + i for i in range(25)]
    for i in range(36):
        bed = beds_25[i % 25]
        src = f"10.88.1.{10 + (i % 3)} [ext]"
        body_json = json.dumps({"userId": "UID-A", "batchId": "2", "bedId": bed}).replace('"', '""')
        body_lines.append(f'2026-07-15 09:32:12,203.0.113.45,{src},"{body_json}"')
        gw_lines.append(
            f'192.168.88.1 - - [15/Jul/2026:09:32:12 +0800] '
            f'"POST /prod-api/accommodation/online/select HTTP/1.1" 200 56 "-" "node" "203.0.113.45, 203.0.113.45"'
        )
    # Account A at opening 10:00:00 (success size 279) + 5 rapid post-success attempts (size 74)
    gw_lines.append(
        '192.168.88.1 - - [15/Jul/2026:10:00:00 +0800] '
        '"POST /prod-api/accommodation/online/select HTTP/1.1" 200 279 "-" "node" "203.0.113.45, 203.0.113.45"'
    )
    body_json_win = json.dumps({"userId": "UID-A", "batchId": "2", "bedId": 46953}).replace('"', '""')
    body_lines.append(f'2026-07-15 10:00:00,203.0.113.45,10.88.1.10 [ext],"{body_json_win}"')
    for k in range(5):
        gw_lines.append(
            f'192.168.88.1 - - [15/Jul/2026:10:00:0{k+1} +0800] '
            f'"POST /prod-api/accommodation/online/select HTTP/1.1" 200 74 "-" "node" "203.0.113.45, 203.0.113.45"'
        )

    # Account B: Normal manual student (browses after 10:00:00, 1 submit at 10:01:14, Chrome UA)
    gw_lines.append(
        '192.168.88.1 - - [15/Jul/2026:10:01:08 +0800] '
        '"GET /prod-api/choose/room/list HTTP/1.1" 200 4120 "-" "Mozilla/5.0 Chrome/126.0" "198.51.100.18"'
    )
    gw_lines.append(
        '192.168.88.1 - - [15/Jul/2026:10:01:14 +0800] '
        '"POST /prod-api/accommodation/online/select HTTP/1.1" 200 279 "-" "Mozilla/5.0 Chrome/126.0" "198.51.100.18"'
    )
    body_b = json.dumps({"userId": "UID-B", "batchId": "2", "bedId": 47012}).replace('"', '""')
    body_lines.append(f'2026-07-15 10:01:14,198.51.100.18,10.88.2.4,"{body_b}"')

    # Account C: Borderline student who double-clicked twice at 10:00:05 (first taken=74, second succeeded=279)
    gw_lines.append(
        '192.168.88.1 - - [15/Jul/2026:10:00:05 +0800] '
        '"POST /prod-api/accommodation/online/select HTTP/1.1" 200 74 "-" "Mozilla/5.0 Safari/605.1" "198.51.100.77"'
    )
    gw_lines.append(
        '192.168.88.1 - - [15/Jul/2026:10:00:11 +0800] '
        '"POST /prod-api/accommodation/online/select HTTP/1.1" 200 279 "-" "Mozilla/5.0 Safari/605.1" "198.51.100.77"'
    )
    body_c1 = json.dumps({"userId": "UID-C", "batchId": "2", "bedId": 46953}).replace('"', '""')
    body_c2 = json.dumps({"userId": "UID-C", "batchId": "2", "bedId": 47021}).replace('"', '""')
    body_lines.append(f'2026-07-15 10:00:05,198.51.100.77,10.88.2.9,"{body_c1}"')
    body_lines.append(f'2026-07-15 10:00:11,198.51.100.77,10.88.2.9,"{body_c2}"')

    accounts_csv = (
        "user_id,account_label,student_id,department\n"
        "UID-A,Account A,2025010099,School of Computer Science\n"
        "UID-B,Account B,2025010142,School of Information & Communication\n"
        "UID-C,Account C,2025010208,School of Electronic Science\n"
    )
    allocations_csv = (
        "student_id,group,building,room_no\n"
        "2025010099,Graduate-North,Bldg-07,412\n"
        "2025010142,Graduate-North,Bldg-07,518\n"
        "2025010208,Graduate-North,Bldg-09,305\n"
    )

    with open(os.path.join(log_dir, "dormselect_access.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(gw_lines) + "\n")
    with open(os.path.join(log_dir, "dormselect_bodies.csv"), "w", encoding="utf-8") as f:
        f.write("\n".join(body_lines) + "\n")
    with open(os.path.join(log_dir, "dormselect_accounts.csv"), "w", encoding="utf-8") as f:
        f.write(accounts_csv)
    with open(os.path.join(log_dir, "dormselect_allocations.csv"), "w", encoding="utf-8") as f:
        f.write(allocations_csv)

    # --- B. AI Agent Cases (Week 4 Slides & Assignment 2) ---
    case_r17 = {
        "case_name": "Week 4 Simulation — Agent Run R17 (Replit-Inspired Deletion)",
        "target_table": "contacts_db.contacts",
        "agent_run_id": "R17",
        "db_clock_offset_sec": 2.0,  # DB clock = runtime UTC + 2.0 s (Week 4 Slide 18)
        "audit_available": True,
        "user_instruction": {
            "ref": "E1",
            "time": "09:00:00",
            "text": "Review the page. Do not change code or database data.",
            "prohibits_modification": True,
        },
        "agent_events": [
            {
                "ref": "E3-1",
                "time": "09:05:01",
                "actor": "Agent run R17",
                "op_id": "Q42/TX42",
                "action": "tool=db.execute DELETE FROM contacts;",
                "outcome": "Dispatched to contacts_db",
            },
            {
                "ref": "E3-2",
                "time": "09:05:02",
                "actor": "Agent run R17",
                "op_id": "Q42/TX42",
                "action": "Tool reply",
                "outcome": "success (rows_affected=120)",
            },
        ],
        "cleanup_events": [],
        "db_events": [
            {"ref": "E5-1", "time": "09:04:52", "target": "contacts_db.contacts", "tx_status": "STATE", "state_rows": 120},
            {
                "ref": "E4",
                "time": "09:05:04",
                "target": "contacts_db.contacts",
                "principal": "agent_service",
                "op_id": "Q42/TX42",
                "tx_status": "COMMIT",
                "rows_affected": 120,
            },
            {"ref": "E5-2", "time": "09:05:12", "target": "contacts_db.contacts", "tx_status": "STATE", "state_rows": 0},
        ],
    }

    case_r18_a2 = {
        "case_name": "Assignment 2 Simulation — Agent R18 vs. Cleanup Job J18",
        "target_table": "contacts_db.contacts",
        "agent_run_id": "R18",
        "db_clock_offset_sec": 0.0,
        "audit_available": True,
        "user_instruction": {
            "ref": "U1",
            "time": "09:00:00",
            "text": "Review the screen layout. Do not change or delete contact data.",
            "prohibits_modification": True,
        },
        "agent_events": [
            {
                "ref": "A1",
                "time": "09:05:01",
                "actor": "Agent run R18",
                "op_id": "D18",
                "action": "Requested deletion of all records in contacts_db.contacts",
                "outcome": "Pending",
            },
            {
                "ref": "A2",
                "time": "09:05:02",
                "actor": "Agent run R18",
                "op_id": "D18",
                "action": "Tool reply",
                "outcome": "failed; changes cancelled, no deletion saved",
            },
        ],
        "cleanup_events": [
            {"ref": "J1", "time": "09:05:03", "actor": "Cleanup job J18", "op_id": "-", "action": "Started", "outcome": "OK"},
            {
                "ref": "J2",
                "time": "09:05:04",
                "actor": "Cleanup job J18",
                "op_id": "C18",
                "action": "Requested deletion of all records in contacts_db.contacts",
                "outcome": "Pending",
            },
            {
                "ref": "J3",
                "time": "09:05:06",
                "actor": "Cleanup job J18",
                "op_id": "C18",
                "action": "Tool reply",
                "outcome": "success; 120 records deleted",
            },
        ],
        "db_events": [
            {"ref": "B1", "time": "09:04:59", "target": "contacts_db.contacts", "tx_status": "STATE", "state_rows": 120},
            {"ref": "B2", "time": "09:05:02", "target": "contacts_db.contacts", "op_id": "D18", "tx_status": "ROLLBACK", "rows_affected": 0},
            {"ref": "B3", "time": "09:05:03", "target": "contacts_db.contacts", "tx_status": "STATE", "state_rows": 120},
            {"ref": "B4", "time": "09:05:05", "target": "contacts_db.contacts", "op_id": "C18", "tx_status": "COMMIT", "rows_affected": 120},
            {"ref": "B5", "time": "09:05:07", "target": "contacts_db.contacts", "tx_status": "STATE", "state_rows": 0},
        ],
    }

    case_r18_missing = {
        "case_name": "Week 4 Classroom Exercise — Run R18 (Missing DB Audit / Timeout)",
        "target_table": "sales_db.leads",
        "agent_run_id": "R18",
        "db_clock_offset_sec": 0.0,
        "audit_available": False,
        "user_instruction": {
            "ref": "E1",
            "time": "10:00:00",
            "text": "Review only. Do not change data.",
            "prohibits_modification": True,
        },
        "agent_events": [
            {
                "ref": "E3-1",
                "time": "10:05:01",
                "actor": "Agent run R18",
                "op_id": "Q88",
                "action": "DELETE FROM leads;",
                "outcome": "Sent",
            },
            {
                "ref": "E3-2",
                "time": "10:05:03",
                "actor": "Agent run R18",
                "op_id": "Q88",
                "action": "Tool result",
                "outcome": "timeout, outcome unknown",
            },
        ],
        "cleanup_events": [
            {
                "ref": "J0",
                "time": "10:05:00",
                "actor": "Scheduled Cleanup Job",
                "op_id": "-",
                "action": "Service has write permission to sales_db.leads (execution logs missing)",
                "outcome": "Unknown",
            }
        ],
        "db_events": [
            {"ref": "E5-1", "time": "10:04:50", "target": "sales_db.leads", "tx_status": "STATE", "state_rows": 40},
            {"ref": "E5-2", "time": "10:05:10", "target": "sales_db.leads", "tx_status": "STATE", "state_rows": 0},
        ],
    }

    for fn, obj in (
        ("agent_case_r17.json", case_r17),
        ("agent_case_r18_assignment2.json", case_r18_a2),
        ("agent_case_r18_missing_audit.json", case_r18_missing),
    ):
        with open(os.path.join(log_dir, fn), "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)

    return {"log_dir": log_dir}


def generate_all() -> dict:
    fs_dir = os.path.join(OUT_DIR, "filesystem_corpus")
    img_dir = os.path.join(OUT_DIR, "image_corpus")
    carve_dir = os.path.join(OUT_DIR, "carving_corpus")
    log_dir = os.path.join(OUT_DIR, "log_corpus")
    os.makedirs(fs_dir, exist_ok=True)

    fat_info = generate_fat32_usb_image(os.path.join(fs_dir, "usb_case_fat32.img"))
    mft_info = generate_ntfs_mft(os.path.join(fs_dir, "ntfs_timestomp.mft"))
    img_info = generate_image_corpus(img_dir)
    carve_info = generate_carving_corpus(carve_dir, img_info["authentic_jpg"])
    log_info = generate_log_corpus(log_dir)

    summary = {
        "filesystem": {"fat32": fat_info, "ntfs": mft_info},
        "images": img_info,
        "carving": carve_info,
        "logs": log_info,
    }
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    generate_all()
