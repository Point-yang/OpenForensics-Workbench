"""Passive-Blind Digital Image Forgery Detection Module.

Zero-dependency pure-Python implementation aligned with 'Image Forgery Detection 2026.pptx':
  - Pure-Python PNG & 24-bit BMP image codec (with optional macOS `sips` JPEG decode)
  - Copy-Move Forgery Detection (CMFD) using overlapping blocks, Hu's 7 Invariant
    Moments (Slides 27-30), lexicographical sorting, shift-vector clustering, and
    visual localization overlay generation
  - JPEG 8x8 DCT Blocking Artifact Measure (BAM) using exact Slide 53 formula:
        B_i = sum_{k=1..64} |D_i(k) - Q(k) * round(D_i(k) / Q(k))|
        BAM = (1 / N) * sum_i B_i
    detecting local tampering, smoothing, or splicing anomalies + heatmap generation
  - Resampling / Interpolation Periodicity Detection (Slides 32-35): linear neighbor
    prediction residuals + DFT spectral periodicity peak analysis
  - Format & Header Consistency + High-Pass Noise Residual (PRNU-inspired, Slide 38)
"""

from __future__ import annotations

import base64
import math
import os
import struct
import subprocess
import tempfile
import zlib
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .carving import parse_jpeg_markers


# ---------------------------------------------------------------------------
# Pure-Python RGB Image Container & PNG / BMP Codec
# ---------------------------------------------------------------------------

@dataclass
class RGBImage:
    width: int
    height: int
    pixels: List[List[Tuple[int, int, int]]]  # pixels[y][x] = (R, G, B)

    def to_grayscale(self) -> List[List[float]]:
        """ITU-R BT.601 luminance Y = 0.299R + 0.587G + 0.114B (JPEG Slide 5)."""
        return [
            [0.299 * r + 0.587 * g + 0.114 * b for (r, g, b) in row]
            for row in self.pixels
        ]

    def copy(self) -> "RGBImage":
        return RGBImage(self.width, self.height, [list(row) for row in self.pixels])

    def to_png_bytes(self) -> bytes:
        return encode_png(self)

    def to_bmp_bytes(self) -> bytes:
        return encode_bmp(self)


def encode_png(img: RGBImage) -> bytes:
    """Encode RGBImage to a valid standard 8-bit RGB PNG using stdlib zlib."""
    raw = bytearray()
    for y in range(img.height):
        raw.append(0)  # Filter type 0 (None)
        row = img.pixels[y]
        for r, g, b in row:
            raw.append(max(0, min(255, int(r))))
            raw.append(max(0, min(255, int(g))))
            raw.append(max(0, min(255, int(b))))

    def make_chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", img.width, img.height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + make_chunk(b"IHDR", ihdr)
        + make_chunk(b"IDAT", idat)
        + make_chunk(b"IEND", b"")
    )


def decode_png(data: bytes) -> RGBImage:
    """Decode standard 8-bit Grayscale / RGB / RGBA PNG in pure Python."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Not a PNG file")
    pos = 8
    width = height = bit_depth = color_type = 0
    idat = bytearray()
    while pos + 12 <= len(data):
        clen = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + clen]
        pos += 12 + clen
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _, _, _ = struct.unpack_from(">IIBBBBB", body, 0)
        elif ctype == b"IDAT":
            idat.extend(body)
        elif ctype == b"IEND":
            break
    if bit_depth != 8 or color_type not in (0, 2, 6):
        raise ValueError(f"Unsupported PNG format: bit_depth={bit_depth}, color_type={color_type}")
    bpp = {0: 1, 2: 3, 6: 4}[color_type]
    raw = zlib.decompress(bytes(idat))
    stride = width * bpp

    def paeth(a: int, b: int, c: int) -> int:
        p = a + b - c
        pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
        if pa <= pb and pa <= pc:
            return a
        return b if pb <= pc else c

    recon_rows: List[bytearray] = []
    idx = 0
    for y in range(height):
        flt = raw[idx]
        idx += 1
        scan = raw[idx : idx + stride]
        idx += stride
        cur = bytearray(stride)
        prev = recon_rows[y - 1] if y > 0 else bytearray(stride)
        for i in range(stride):
            x = scan[i]
            a = cur[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if flt == 0:
                val = x
            elif flt == 1:
                val = (x + a) & 0xFF
            elif flt == 2:
                val = (x + b) & 0xFF
            elif flt == 3:
                val = (x + ((a + b) >> 1)) & 0xFF
            elif flt == 4:
                val = (x + paeth(a, b, c)) & 0xFF
            else:
                raise ValueError(f"Unsupported PNG filter type {flt}")
            cur[i] = val
        recon_rows.append(cur)

    pixels: List[List[Tuple[int, int, int]]] = []
    for y in range(height):
        row_b = recon_rows[y]
        row: List[Tuple[int, int, int]] = []
        for x in range(width):
            o = x * bpp
            if bpp == 1:
                v = row_b[o]
                row.append((v, v, v))
            else:
                row.append((row_b[o], row_b[o + 1], row_b[o + 2]))
        pixels.append(row)
    return RGBImage(width, height, pixels)


def encode_bmp(img: RGBImage) -> bytes:
    """Encode RGBImage to standard 24-bit uncompressed Windows BMP."""
    row_stride = ((img.width * 24 + 31) // 32) * 4
    pad = row_stride - img.width * 3
    raster_size = row_stride * img.height
    file_size = 54 + raster_size
    file_hdr = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_hdr = struct.pack("<IiiHHIIiiII", 40, img.width, img.height, 1, 24, 0, raster_size, 2835, 2835, 0, 0)
    body = bytearray()
    for y in range(img.height - 1, -1, -1):  # bottom-up BMP order
        for r, g, b in img.pixels[y]:
            body.append(max(0, min(255, int(b))))
            body.append(max(0, min(255, int(g))))
            body.append(max(0, min(255, int(r))))
        if pad:
            body.extend(b"\x00" * pad)
    return file_hdr + dib_hdr + bytes(body)


def decode_bmp(data: bytes) -> RGBImage:
    """Decode standard 24-bit uncompressed BMP."""
    if len(data) < 54 or data[0:2] != b"BM":
        raise ValueError("Not a BMP file")
    roff = struct.unpack_from("<I", data, 10)[0]
    w, h = struct.unpack_from("<ii", data, 18)
    bpp = struct.unpack_from("<H", data, 28)[0]
    if bpp != 24:
        raise ValueError(f"Only 24-bit BMP supported directly (got {bpp}-bit)")
    top_down = h < 0
    ah = abs(h)
    stride = ((w * 24 + 31) // 32) * 4
    pixels: List[List[Tuple[int, int, int]]] = [[(0, 0, 0)] * w for _ in range(ah)]
    for row_idx in range(ah):
        y = row_idx if top_down else (ah - 1 - row_idx)
        base = roff + row_idx * stride
        row = pixels[y]
        for x in range(w):
            o = base + x * 3
            row[x] = (data[o + 2], data[o + 1], data[o])
    return RGBImage(w, ah, pixels)


def load_image_bytes(data: bytes) -> Tuple[RGBImage, str]:
    """Load PNG, BMP, or JPEG (via macOS sips fallback) into an RGBImage."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return decode_png(data), "PNG"
    if data.startswith(b"BM"):
        return decode_bmp(data), "BMP"
    if data.startswith(b"\xFF\xD8"):
        # Convert JPEG to temporary PNG using built-in macOS sips
        with tempfile.TemporaryDirectory() as td:
            in_p = os.path.join(td, "in.jpg")
            out_p = os.path.join(td, "out.png")
            with open(in_p, "wb") as f:
                f.write(data)
            subprocess.run(
                ["sips", "-s", "format", "png", in_p, "--out", out_p],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            with open(out_p, "rb") as f:
                return decode_png(f.read()), "JPEG"
    raise ValueError("Unsupported image format (expected PNG, BMP, or JPEG).")


# ---------------------------------------------------------------------------
# 1. Copy-Move Forgery Detection (CMFD) with Hu's 7 Invariant Moments (Slides 27-30)
# ---------------------------------------------------------------------------

def compute_hu_moments(patch: List[List[float]]) -> Tuple[float, ...]:
    """Compute Hu's 7 translation/scale/rotation-invariant moments (Slide 30)."""
    h = len(patch)
    w = len(patch[0])
    m00 = m10 = m01 = 0.0
    for y in range(h):
        row = patch[y]
        for x in range(w):
            v = row[x]
            m00 += v
            m10 += x * v
            m01 += y * v
    if m00 < 1e-6:
        return (0.0,) * 7
    cx = m10 / m00
    cy = m01 / m00

    mu20 = mu02 = mu11 = mu30 = mu03 = mu21 = mu12 = 0.0
    for y in range(h):
        dy = y - cy
        dy2 = dy * dy
        row = patch[y]
        for x in range(w):
            v = row[x]
            dx = x - cx
            dx2 = dx * dx
            mu20 += dx2 * v
            mu02 += dy2 * v
            mu11 += dx * dy * v
            mu30 += dx2 * dx * v
            mu03 += dy2 * dy * v
            mu21 += dx2 * dy * v
            mu12 += dx * dy2 * v

    inv2 = 1.0 / (m00 * m00)
    inv25 = 1.0 / (m00 ** 2.5)
    n20 = mu20 * inv2
    n02 = mu02 * inv2
    n11 = mu11 * inv2
    n30 = mu30 * inv25
    n03 = mu03 * inv25
    n21 = mu21 * inv25
    n12 = mu12 * inv25

    h1 = n20 + n02
    h2 = (n20 - n02) ** 2 + 4.0 * (n11 ** 2)
    h3 = (n30 - 3.0 * n12) ** 2 + (3.0 * n21 - n03) ** 2
    h4 = (n30 + n12) ** 2 + (n21 + n03) ** 2
    h5 = (
        (n30 - 3.0 * n12) * (n30 + n12) * ((n30 + n12) ** 2 - 3.0 * (n21 + n03) ** 2)
        + (3.0 * n21 - n03) * (n21 + n03) * (3.0 * (n30 + n12) ** 2 - (n21 + n03) ** 2)
    )
    h6 = (
        (n20 - n02) * ((n30 + n12) ** 2 - (n21 + n03) ** 2)
        + 4.0 * n11 * (n30 + n12) * (n21 + n03)
    )
    h7 = (
        (3.0 * n21 - n03) * (n30 + n12) * ((n30 + n12) ** 2 - 3.0 * (n21 + n03) ** 2)
        - (n30 - 3.0 * n12) * (n21 + n03) * (3.0 * (n30 + n12) ** 2 - (n21 + n03) ** 2)
    )

    # Log-scale stabilization for Euclidean matching
    def slog(val: float) -> float:
        if abs(val) < 1e-30:
            return 0.0
        return math.copysign(math.log10(abs(val) + 1e-30), val)

    return tuple(slog(v) for v in (h1, h2, h3, h4, h5, h6, h7))


def detect_copy_move(
    img: RGBImage,
    block_size: int = 8,
    stride: int = 4,
    min_distance: int = 16,
    feature_threshold: float = 0.65,
    min_cluster_pairs: int = 6,
    min_std: float = 8.0,
) -> Dict[str, Any]:
    """Block-based Copy-Move Forgery Detection using Hu Moments + Shift-Vector Consensus."""
    gray = img.to_grayscale()
    h, w = img.height, img.width
    features: List[Tuple[Tuple[float, ...], int, int]] = []

    for y in range(0, h - block_size + 1, stride):
        for x in range(0, w - block_size + 1, stride):
            patch = [gray[y + dy][x : x + block_size] for dy in range(block_size)]
            vals = [v for row in patch for v in row]
            mean_v = sum(vals) / len(vals)
            var_v = sum((v - mean_v) ** 2 for v in vals) / len(vals)
            std_v = math.sqrt(var_v)
            # Ignore flat uniform regions to prevent false matches on solid backgrounds
            if std_v < min_std:
                continue
            hu = compute_hu_moments(patch)
            # 10-D feature vector: normalized mean, std, 4 quadrant means, first 4 Hu moments
            half = block_size // 2
            q1 = sum(patch[r][c] for r in range(half) for c in range(half)) / (half * half)
            q2 = sum(patch[r][c] for r in range(half) for c in range(half, block_size)) / (half * half)
            q3 = sum(patch[r][c] for r in range(half, block_size) for c in range(half)) / (half * half)
            q4 = sum(patch[r][c] for r in range(half, block_size) for c in range(half, block_size)) / (half * half)
            feat = (
                mean_v / 32.0,
                std_v / 32.0,
                (q1 - mean_v) / 32.0,
                (q2 - mean_v) / 32.0,
                (q3 - mean_v) / 32.0,
                (q4 - mean_v) / 32.0,
                hu[0] * 0.25,
                hu[1] * 0.15,
                hu[2] * 0.10,
                hu[3] * 0.10,
            )
            features.append((feat, x, y))

    # Lexicographical sort on feature vector (Slide 27)
    features.sort(key=lambda item: item[0])

    # Search neighborhood window in sorted list and accumulate shift vectors
    shift_bins: Dict[Tuple[int, int], List[Tuple[Tuple[int, int], Tuple[int, int], float]]] = defaultdict(list)
    window = 10
    n_feat = len(features)

    for i in range(n_feat):
        f1, x1, y1 = features[i]
        for j in range(i + 1, min(n_feat, i + window + 1)):
            f2, x2, y2 = features[j]
            # Quick early reject on primary sort coordinate
            if abs(f2[0] - f1[0]) > feature_threshold:
                break
            dist_sq = sum((a - b) ** 2 for a, b in zip(f1, f2))
            if dist_sq > feature_threshold * feature_threshold:
                continue
            dx, dy = x2 - x1, y2 - y1
            if dx < 0 or (dx == 0 and dy < 0):
                dx, dy = -dx, -dy
                p1, p2 = (x2, y2), (x1, y1)
            else:
                p1, p2 = (x1, y1), (x2, y2)
            spatial_dist = math.hypot(dx, dy)
            if spatial_dist < min_distance:
                continue
            # Quantize shift vector to stride grid to group translated copies robustly
            key = (round(dx / stride) * stride, round(dy / stride) * stride)
            shift_bins[key].append((p1, p2, math.sqrt(dist_sq)))

    # Keep consensus shift vectors exceeding min_cluster_pairs
    detected_clusters = []
    matched_mask = [[0] * w for _ in range(h)]  # 1 = source region, 2 = copied region

    for shift, pairs in sorted(shift_bins.items(), key=lambda kv: len(kv[1]), reverse=True):
        if len(pairs) < min_cluster_pairs:
            continue
        detected_clusters.append(
            {
                "shift_vector": {"dx": shift[0], "dy": shift[1]},
                "matched_block_pairs": len(pairs),
                "mean_feature_distance": round(sum(p[2] for p in pairs) / len(pairs), 4),
            }
        )
        for (x1, y1), (x2, y2), _ in pairs:
            for r in range(y1, min(h, y1 + block_size)):
                for c in range(x1, min(w, x1 + block_size)):
                    if matched_mask[r][c] == 0:
                        matched_mask[r][c] = 1
            for r in range(y2, min(h, y2 + block_size)):
                for c in range(x2, min(w, x2 + block_size)):
                    matched_mask[r][c] = 2

    # Generate visual overlay PNG highlighting source (cyan) and cloned target (red)
    overlay = img.copy()
    flagged_pixels = 0
    for y in range(h):
        for x in range(w):
            m = matched_mask[y][x]
            if m != 0:
                flagged_pixels += 1
                r, g, b = overlay.pixels[y][x]
                if m == 1:
                    overlay.pixels[y][x] = (int(r * 0.45), int(g * 0.45 + 140), int(b * 0.45 + 140))
                else:
                    overlay.pixels[y][x] = (int(r * 0.45 + 140), int(g * 0.35), int(b * 0.35))

    is_forged = len(detected_clusters) > 0
    overlay_b64 = base64.b64encode(overlay.to_png_bytes()).decode("ascii")

    return {
        "method": "Copy-Move Forgery Detection (Hu Moments + Shift-Vector Consensus)",
        "image_dimensions": {"width": w, "height": h},
        "textured_blocks_analyzed": n_feat,
        "forgery_detected": is_forged,
        "dominant_shift_clusters": detected_clusters[:5],
        "flagged_pixel_ratio": round(flagged_pixels / max(1, w * h), 4),
        "mask": matched_mask,
        "overlay_png_base64": overlay_b64,
        "forensic_note": (
            f"Detected {len(detected_clusters)} consistent copy-move shift cluster(s)."
            if is_forged
            else "No statistically consistent duplicated block shift cluster detected above threshold."
        ),
    }


# ---------------------------------------------------------------------------
# 2. JPEG 8x8 DCT Blocking Artifact Measure — BAM (Slides 52-54)
# ---------------------------------------------------------------------------

# Standard JPEG Annex K Luminance Quantization Matrix (quality ~50 baseline, Slide 10 of Orphaned JPEG)
STD_JPEG_LUMA_Q = [
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103, 99,
]

# Precomputed 8x8 1-D DCT basis matrix C[u][x]
_DCT_C = [
    [
        (math.sqrt(1.0 / 8.0) if u == 0 else math.sqrt(2.0 / 8.0))
        * math.cos(((2 * x + 1) * u * math.pi) / 16.0)
        for x in range(8)
    ]
    for u in range(8)
]


def dct2_8x8(block: List[List[float]]) -> List[float]:
    """Exact separable 2-D 8x8 Discrete Cosine Transform (level-shifted by -128)."""
    # Row transform: T = block * C^T
    tmp = [[0.0] * 8 for _ in range(8)]
    for y in range(8):
        row = block[y]
        for u in range(8):
            cu = _DCT_C[u]
            s = 0.0
            for x in range(8):
                s += (row[x] - 128.0) * cu[x]
            tmp[y][u] = s
    # Column transform: D = C * T
    out = [0.0] * 64
    for v in range(8):
        cv = _DCT_C[v]
        for u in range(8):
            s = 0.0
            for y in range(8):
                s += cv[y] * tmp[y][u]
            out[v * 8 + u] = s
    return out


def compute_bam(
    img: RGBImage, q_table: Optional[List[int]] = None, quality_scale: float = 0.5
) -> Dict[str, Any]:
    """Compute exact 8x8 DCT Blocking Artifact Measure (Image Forgery Detection 2026 Slide 53).

    B_i = sum_{k=1..64} |D_i(k) - Q(k) * round(D_i(k) / Q(k))|
    BAM = (1 / N) * sum_{i=1..N} B_i
    """
    gray = img.to_grayscale()
    bh = img.height // 8
    bw = img.width // 8
    if bh == 0 or bw == 0:
        return {"error": "Image smaller than 8x8."}

    if q_table and len(q_table) == 64:
        q = [max(1, int(v)) for v in q_table]
    else:
        q = [max(1, int(round(v * quality_scale))) for v in STD_JPEG_LUMA_Q]

    block_b: List[List[float]] = [[0.0] * bw for _ in range(bh)]
    all_b: List[float] = []

    for by in range(bh):
        y0 = by * 8
        for bx in range(bw):
            x0 = bx * 8
            patch = [gray[y0 + dy][x0 : x0 + 8] for dy in range(8)]
            coeffs = dct2_8x8(patch)
            bi = 0.0
            for k in range(64):
                qk = q[k]
                dk = coeffs[k]
                bi += abs(dk - qk * round(dk / qk))
            block_b[by][bx] = bi
            all_b.append(bi)

    mean_bam = sum(all_b) / len(all_b)
    var_bam = sum((v - mean_bam) ** 2 for v in all_b) / len(all_b)
    std_bam = math.sqrt(var_bam)
    sorted_b = sorted(all_b)
    median_bam = sorted_b[len(sorted_b) // 2]

    # Detect local BAM anomaly blocks (|B_i - median| > 2.0 * std, e.g. smoothed/spliced patch)
    anomalous_blocks: List[Dict[str, Any]] = []
    for by in range(bh):
        for bx in range(bw):
            bi = block_b[by][bx]
            z = (bi - mean_bam) / (std_bam + 1e-6)
            if abs(z) >= 1.8:
                anomalous_blocks.append({"bx": bx, "by": by, "B_i": round(bi, 2), "z_score": round(z, 2)})

    # Render colorized BAM heatmap PNG (blue=low quantization error, red=high B_i anomaly)
    b_min = min(all_b)
    b_max = max(all_b)
    span = max(1e-6, b_max - b_min)
    heat_pixels: List[List[Tuple[int, int, int]]] = [[(0, 0, 0)] * (bw * 8) for _ in range(bh * 8)]
    for by in range(bh):
        for bx in range(bw):
            norm = (block_b[by][bx] - b_min) / span
            # Turbo-like perceptual heatmap ramp: dark blue -> cyan -> yellow -> red
            r = int(255 * min(1.0, max(0.0, 1.5 * norm - 0.25)))
            g = int(255 * min(1.0, max(0.0, 1.5 - abs(2.0 * norm - 1.0) * 1.5)))
            b = int(255 * min(1.0, max(0.0, 1.25 - 1.5 * norm)))
            for dy in range(8):
                for dx in range(8):
                    heat_pixels[by * 8 + dy][bx * 8 + dx] = (r, g, b)

    heat_img = RGBImage(bw * 8, bh * 8, heat_pixels)
    heat_b64 = base64.b64encode(heat_img.to_png_bytes()).decode("ascii")

    return {
        "method": "JPEG 8x8 DCT Blocking Artifact Measure (BAM)",
        "blocks_grid": {"cols": bw, "rows": bh, "total_blocks": len(all_b)},
        "global_bam": round(mean_bam, 3),
        "median_bam": round(median_bam, 3),
        "std_bam": round(std_bam, 3),
        "min_block_b": round(b_min, 3),
        "max_block_b": round(b_max, 3),
        "anomalous_block_count": len(anomalous_blocks),
        "anomalous_block_ratio": round(len(anomalous_blocks) / max(1, len(all_b)), 4),
        "top_anomalies": sorted(anomalous_blocks, key=lambda x: abs(x["z_score"]), reverse=True)[:12],
        "heatmap_png_base64": heat_b64,
        "forensic_note": (
            "Large local deviations in B_i relative to surrounding blocks indicate post-compression "
            "filtering, skin smoothing, or splicing of content with mismatched JPEG quantization grids."
        ),
    }


# ---------------------------------------------------------------------------
# 3. Resampling / Interpolation Periodicity Detection (Slides 32-35)
# ---------------------------------------------------------------------------

def detect_resampling(img: RGBImage, sigma: float = 2.0) -> Dict[str, Any]:
    """Detect periodic neighbor interpolation correlations (Slides 34-35).

    For upsampled/resized signals, g[2i] ≈ 0.5*g[2i-1] + 0.5*g[2i+1], causing
    periodic spikes in the linear-prediction probability map p[x] = exp(-r[x]^2 / 2*sigma^2)
    which manifest as sharp non-DC peaks in its 1-D DFT magnitude spectrum.
    """
    gray = img.to_grayscale()
    h, w = img.height, img.width
    if w < 16 or h < 16:
        return {"error": "Image too small for resampling analysis."}

    # Average horizontal probability profile across all rows
    col_p = [0.0] * (w - 2)
    for y in range(h):
        row = gray[y]
        for x in range(1, w - 1):
            r = row[x] - 0.5 * (row[x - 1] + row[x + 1])
            col_p[x - 1] += math.exp(-(r * r) / (2.0 * sigma * sigma))
    col_p = [v / h for v in col_p]

    # Remove DC mean before DFT
    mean_p = sum(col_p) / len(col_p)
    sig = [v - mean_p for v in col_p]
    n = len(sig)

    # Compute positive-frequency DFT magnitudes (k = 2 .. n//2)
    mags: List[Tuple[int, float]] = []
    for k in range(2, n // 2 + 1):
        re = im = 0.0
        angle_step = -2.0 * math.pi * k / n
        for t in range(n):
            ang = angle_step * t
            re += sig[t] * math.cos(ang)
            im += sig[t] * math.sin(ang)
        mags.append((k, math.hypot(re, im)))

    avg_mag = sum(m for _, m in mags) / max(1, len(mags))
    peak_k, peak_mag = max(mags, key=lambda x: x[1])
    peak_ratio = peak_mag / (avg_mag + 1e-9)
    nyquist_mag = mags[-1][1] if mags else 0.0
    nyquist_ratio = nyquist_mag / (avg_mag + 1e-9)

    resampled_flag = peak_ratio >= 7.0
    return {
        "method": "1D/2D Linear-Predictor Resampling Periodicity Detector",
        "mean_interpolation_prob": round(mean_p, 4),
        "dominant_freq_bin": peak_k,
        "normalized_freq": round(peak_k / n, 4),
        "spectral_peak_to_mean_ratio": round(peak_ratio, 3),
        "nyquist_ratio": round(nyquist_ratio, 3),
        "resampling_detected": resampled_flag,
        "forensic_note": (
            f"Strong periodic spectral peak (ratio={peak_ratio:.2f} at f={peak_k/n:.3f}) "
            "supports geometric resampling / interpolation."
            if resampled_flag
            else f"No significant periodic interpolation peak detected (peak/mean={peak_ratio:.2f})."
        ),
    }


# ---------------------------------------------------------------------------
# 4. High-Pass Noise Residual Consistency (PRNU-inspired, Slide 38) + Header Check
# ---------------------------------------------------------------------------

def analyze_noise_consistency(img: RGBImage, grid: int = 4) -> Dict[str, Any]:
    """Compute local 3x3 denoised residual W = I - F(I) variance across spatial tiles (Slide 38)."""
    gray = img.to_grayscale()
    h, w = img.height, img.width
    tile_h = max(8, h // grid)
    tile_w = max(8, w // grid)
    tile_vars: List[Dict[str, Any]] = []

    for gy in range(grid):
        for gx in range(grid):
            y0, y1 = gy * tile_h, min(h - 1, (gy + 1) * tile_h)
            x0, x1 = gx * tile_w, min(w - 1, (gx + 1) * tile_w)
            res_vals: List[float] = []
            for y in range(max(1, y0), y1):
                for x in range(max(1, x0), x1):
                    avg_nb = (
                        gray[y - 1][x] + gray[y + 1][x] + gray[y][x - 1] + gray[y][x + 1]
                    ) * 0.25
                    res_vals.append(gray[y][x] - avg_nb)
            if not res_vals:
                continue
            mu = sum(res_vals) / len(res_vals)
            var = sum((v - mu) ** 2 for v in res_vals) / len(res_vals)
            tile_vars.append({"tile_x": gx, "tile_y": gy, "noise_std": round(math.sqrt(var), 3)})

    stds = [t["noise_std"] for t in tile_vars]
    ratio = (max(stds) / (min(stds) + 1e-6)) if stds else 1.0
    return {
        "method": "Local High-Pass Noise Residual Consistency (PRNU-inspired)",
        "grid_size": f"{grid}x{grid}",
        "min_tile_std": round(min(stds), 3) if stds else 0.0,
        "max_tile_std": round(max(stds), 3) if stds else 0.0,
        "max_to_min_noise_ratio": round(ratio, 3),
        "inconsistency_flagged": ratio >= 2.2,
        "tiles": tile_vars,
    }


def full_image_forensic_analysis(image_bytes: bytes) -> Dict[str, Any]:
    """Run complete passive-blind forensic battery on raw image bytes (PNG, BMP, or JPEG)."""
    img, fmt = load_image_bytes(image_bytes)
    header_info: Dict[str, Any] = {"format": fmt, "width": img.width, "height": img.height}
    q_table = None
    if fmt == "JPEG":
        jinfo = parse_jpeg_markers(image_bytes)
        header_info["jpeg_markers"] = jinfo
        if jinfo.get("dqt_tables"):
            q_table = jinfo["dqt_tables"][0]["values"]
        # Scan for common editing software tags in EXIF / COM segments
        lower_raw = image_bytes[:65536].lower()
        editors = [s for s in (b"photoshop", b"gimp", b"lightroom", b"adobe", b"meitu", b"pillow") if s in lower_raw]
        header_info["software_traces"] = [e.decode("ascii") for e in editors]

    cmfd = detect_copy_move(img)
    # Remove raw nested mask matrix from JSON summary for compactness
    cmfd_summary = {k: v for k, v in cmfd.items() if k != "mask"}
    bam = compute_bam(img, q_table=q_table)
    resamp = detect_resampling(img)
    noise = analyze_noise_consistency(img)

    return {
        "header_and_format": header_info,
        "copy_move": cmfd_summary,
        "jpeg_bam": bam,
        "resampling": resamp,
        "noise_consistency": noise,
        "source_png_base64": base64.b64encode(img.to_png_bytes()).decode("ascii"),
    }
