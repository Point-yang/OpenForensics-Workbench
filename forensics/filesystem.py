"""File System Forensic Analysis Module (MBR/GPT, FAT32, NTFS $MFT).

Implements low-level binary structure parsers aligned with course module
'FileSystem.pptx':
  - Disk Partition Analysis: MBR (LBA 0) and GPT Header / Partition Entries (LBA 1+)
  - FAT32 Analysis: DBR parsing, FAT cluster chain traversal, FDT active and
    deleted (0xE5) directory entry detection, deleted file recovery & SHA-256 hash
  - NTFS $MFT Analysis: FILE record header parsing with USA/Fixup verification,
    0x10 ($STANDARD_INFORMATION) vs 0x30 ($FILE_NAME) MACE timestamp comparison
    for Timestomping detection, 0x80 ($DATA) resident & non-resident Data Run
    decoding, and $Bitmap unallocated cluster statistics.
"""

from __future__ import annotations

import datetime
import hashlib
import struct
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def filetime_to_iso(ft: int) -> Optional[str]:
    """Convert 64-bit Windows NTFS FILETIME (100ns ticks since 1601-01-01) to UTC ISO."""
    if ft <= 0:
        return None
    try:
        epoch_diff = 116444736000000000  # 100ns ticks between 1601 and 1970
        unix_seconds = (ft - epoch_diff) / 1e7
        dt = datetime.datetime.fromtimestamp(unix_seconds, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def iso_to_filetime(dt_utc: datetime.datetime) -> int:
    """Convert a UTC datetime to 64-bit Windows NTFS FILETIME."""
    epoch_diff = 116444736000000000
    if dt_utc.tzinfo is None:
        dt_utc = dt_utc.replace(tzinfo=datetime.timezone.utc)
    return int(dt_utc.timestamp() * 1e7) + epoch_diff


def dos_datetime_to_iso(dos_date: int, dos_time: int) -> Optional[str]:
    """Decode FAT32 16-bit DOS date & time bitfields (FileSystem.pptx Slide 14)."""
    if dos_date == 0:
        return None
    day = dos_date & 0x1F
    month = (dos_date >> 5) & 0x0F
    year = 1980 + ((dos_date >> 9) & 0x7F)
    sec = (dos_time & 0x1F) * 2
    minute = (dos_time >> 5) & 0x3F
    hour = (dos_time >> 11) & 0x1F
    try:
        dt = datetime.datetime(year, max(1, month), max(1, day), min(23, hour), min(59, minute), min(59, sec))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{sec:02d}"


# ---------------------------------------------------------------------------
# MBR & GPT Volume / Partition Analysis
# ---------------------------------------------------------------------------

MBR_PART_TYPES = {
    0x00: "Empty",
    0x01: "FAT12",
    0x04: "FAT16 (<32MB)",
    0x06: "FAT16",
    0x07: "NTFS / exFAT / HPFS",
    0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)",
    0x0E: "FAT16 (LBA)",
    0x0F: "Extended (LBA)",
    0x82: "Linux Swap",
    0x83: "Linux Native (ext2/3/4)",
    0xEE: "GPT Protective MBR",
    0xEF: "EFI System Partition",
}


def parse_mbr(image_bytes: bytes) -> Dict[str, Any]:
    """Parse Master Boot Record at LBA 0 (512 bytes)."""
    if len(image_bytes) < 512:
        return {"valid": False, "error": "Image smaller than 512 bytes."}
    sig = struct.unpack_from("<H", image_bytes, 510)[0]
    partitions: List[Dict[str, Any]] = []
    for idx in range(4):
        off = 446 + idx * 16
        boot, sh, ss, sc, ptype, eh, es, ec, lba_start, sectors = struct.unpack_from(
            "<BBBBBBBBII", image_bytes, off
        )
        if ptype == 0 and sectors == 0:
            continue
        partitions.append(
            {
                "slot": idx + 1,
                "bootable": boot == 0x80,
                "type_hex": f"0x{ptype:02X}",
                "type_name": MBR_PART_TYPES.get(ptype, "Unknown"),
                "lba_start": lba_start,
                "sector_count": sectors,
                "size_bytes": sectors * 512,
            }
        )
    has_gpt = any(p["type_hex"] == "0xEE" for p in partitions)
    return {
        "valid": sig == 0xAA55,
        "signature": f"0x{sig:04X}",
        "is_protective_mbr": has_gpt,
        "partitions": partitions,
    }


def parse_gpt(image_bytes: bytes) -> Dict[str, Any]:
    """Parse GUID Partition Table header at LBA 1 and entries at LBA 2."""
    if len(image_bytes) < 1024:
        return {"valid": False, "error": "Image too small for GPT header."}
    magic = image_bytes[512:520]
    if magic != b"EFI PART":
        return {"valid": False, "error": "Missing 'EFI PART' signature at LBA 1."}
    rev, hdr_size, crc32, _, cur_lba, bak_lba, first_lba, last_lba = struct.unpack_from(
        "<IIIIQQQQ", image_bytes, 520
    )
    disk_guid = image_bytes[568:584].hex()
    part_lba, num_entries, entry_size = struct.unpack_from("<QII", image_bytes, 584)
    entries: List[Dict[str, Any]] = []
    base = part_lba * 512
    for i in range(min(num_entries, 128)):
        off = base + i * entry_size
        if off + entry_size > len(image_bytes):
            break
        type_guid = image_bytes[off : off + 16]
        if type_guid == b"\x00" * 16:
            continue
        uniq_guid = image_bytes[off + 16 : off + 32]
        start_lba, end_lba, attrs = struct.unpack_from("<QQQ", image_bytes, off + 32)
        raw_name = image_bytes[off + 56 : off + 128]
        name = raw_name.decode("utf-16-le", errors="ignore").rstrip("\x00")
        entries.append(
            {
                "index": i + 1,
                "name": name or f"Partition-{i+1}",
                "type_guid": type_guid.hex(),
                "unique_guid": uniq_guid.hex(),
                "start_lba": start_lba,
                "end_lba": end_lba,
                "sectors": end_lba - start_lba + 1,
                "attributes": f"0x{attrs:016X}",
            }
        )
    return {
        "valid": True,
        "signature": "EFI PART",
        "current_lba": cur_lba,
        "backup_lba": bak_lba,
        "first_usable_lba": first_lba,
        "last_usable_lba": last_lba,
        "disk_guid": disk_guid,
        "entries": entries,
    }


# ---------------------------------------------------------------------------
# FAT32 Parser & Deleted Entry Recovery (FileSystem.pptx Slides 12-18)
# ---------------------------------------------------------------------------

def parse_fat32_image(image_bytes: bytes, partition_offset: int = 0) -> Dict[str, Any]:
    """Parse a FAT32 volume (DBR, FAT1, Root FDT) and recover active & deleted entries."""
    buf = image_bytes[partition_offset:]
    if len(buf) < 512:
        return {"valid": False, "error": "Volume smaller than 512 bytes."}

    oem = buf[3:11].decode("ascii", errors="replace").strip()
    bytes_per_sector, sectors_per_cluster, reserved_sectors, num_fats = struct.unpack_from(
        "<HBHB", buf, 11
    )
    total_sectors_32 = struct.unpack_from("<I", buf, 32)[0]
    fat_size_32 = struct.unpack_from("<I", buf, 36)[0]
    root_cluster = struct.unpack_from("<I", buf, 44)[0]
    vol_label = buf[71:82].decode("ascii", errors="replace").strip()
    fs_type = buf[82:90].decode("ascii", errors="replace").strip()
    boot_sig = struct.unpack_from("<H", buf, 510)[0]

    if bytes_per_sector not in (512, 1024, 2048, 4096) or sectors_per_cluster == 0 or fat_size_32 == 0:
        return {"valid": False, "error": "Invalid FAT32 DBR geometry."}

    cluster_size = bytes_per_sector * sectors_per_cluster
    fat_offset = reserved_sectors * bytes_per_sector
    data_offset = (reserved_sectors + num_fats * fat_size_32) * bytes_per_sector

    # Parse FAT1 entries (4 bytes per entry, lower 28 bits significant)
    fat_bytes = buf[fat_offset : fat_offset + fat_size_32 * bytes_per_sector]
    fat_count = len(fat_bytes) // 4
    fat_table = [struct.unpack_from("<I", fat_bytes, i * 4)[0] & 0x0FFFFFFF for i in range(fat_count)]

    def cluster_to_offset(c: int) -> int:
        return data_offset + (c - 2) * cluster_size

    def read_chain(start_cluster: int, file_size: int, is_deleted: bool) -> Tuple[bytes, List[int], str]:
        if start_cluster < 2:
            return b"", [], "No cluster allocated"
        clusters_needed = max(1, (file_size + cluster_size - 1) // cluster_size)
        chain: List[int] = []
        note = "FAT chain traversed"
        if not is_deleted:
            cur = start_cluster
            visited = set()
            while 2 <= cur < len(fat_table) and cur not in visited and len(chain) < clusters_needed + 4:
                visited.add(cur)
                chain.append(cur)
                nxt = fat_table[cur]
                if nxt >= 0x0FFFFFF8 or nxt == 0:
                    break
                cur = nxt
        else:
            # When deleted on FAT32, FAT entries are zeroed out (Slide 17);
            # assume contiguous unallocated recovery from start_cluster for file_size bytes
            note = "FAT entries zeroed on delete; contiguous recovery from FDT start cluster"
            for i in range(clusters_needed):
                c = start_cluster + i
                if cluster_to_offset(c) + cluster_size <= len(buf):
                    chain.append(c)

        chunks = []
        for c in chain:
            off = cluster_to_offset(c)
            chunks.append(buf[off : off + cluster_size])
        raw = b"".join(chunks)[:file_size]
        return raw, chain, note

    # Read root directory cluster chain
    root_raw, root_clusters, _ = read_chain(root_cluster, cluster_size * 4, is_deleted=False)
    entries: List[Dict[str, Any]] = []
    for i in range(0, len(root_raw), 32):
        rec = root_raw[i : i + 32]
        if len(rec) < 32 or rec[0] == 0x00:
            break
        attr = rec[11]
        if attr == 0x0F or (attr & 0x08):  # LFN entry or volume label
            continue
        is_deleted = rec[0] == 0xE5
        raw_name = rec[0:8]
        raw_ext = rec[8:11]
        if is_deleted:
            name_part = ("?" + raw_name[1:].decode("ascii", errors="replace")).strip()
        else:
            name_part = raw_name.decode("ascii", errors="replace").strip()
        ext_part = raw_ext.decode("ascii", errors="replace").strip()
        filename = f"{name_part}.{ext_part}" if ext_part else name_part

        crt_time, crt_date, acc_date, cl_high, wrt_time, wrt_date, cl_low, file_size = struct.unpack_from(
            "<HHHHHHHI", rec, 14
        )
        start_cluster = (cl_high << 16) | cl_low
        content, chain, recovery_note = read_chain(start_cluster, file_size, is_deleted)
        sha256 = hashlib.sha256(content).hexdigest() if content else ""
        preview = ""
        if content:
            try:
                text_sample = content[:160].decode("utf-8")
                if all(ch.isprintable() or ch in "\r\n\t" for ch in text_sample):
                    preview = text_sample
                else:
                    preview = content[:32].hex().upper()
            except UnicodeDecodeError:
                preview = content[:32].hex().upper()

        entries.append(
            {
                "fdt_index": i // 32,
                "status": "DELETED (0xE5)" if is_deleted else "ACTIVE",
                "is_deleted": is_deleted,
                "filename": filename,
                "attributes": f"0x{attr:02X}",
                "is_directory": bool(attr & 0x10),
                "start_cluster": start_cluster,
                "cluster_chain": chain,
                "file_size": file_size,
                "created": dos_datetime_to_iso(crt_date, crt_time),
                "modified": dos_datetime_to_iso(wrt_date, wrt_time),
                "accessed": dos_datetime_to_iso(acc_date, 0),
                "sha256": sha256,
                "recovery_note": recovery_note,
                "preview": preview,
            }
        )

    allocated_clusters = sum(1 for c in fat_table[2:] if c != 0)
    total_data_clusters = max(0, (len(buf) - data_offset) // cluster_size)

    return {
        "valid": boot_sig == 0xAA55,
        "filesystem": "FAT32",
        "dbr": {
            "oem_name": oem,
            "volume_label": vol_label,
            "fs_type_label": fs_type,
            "bytes_per_sector": bytes_per_sector,
            "sectors_per_cluster": sectors_per_cluster,
            "cluster_size_bytes": cluster_size,
            "reserved_sectors": reserved_sectors,
            "num_fats": num_fats,
            "fat_size_sectors": fat_size_32,
            "root_cluster": root_cluster,
            "total_sectors": total_sectors_32,
            "fat1_byte_offset": fat_offset,
            "data_region_byte_offset": data_offset,
        },
        "cluster_summary": {
            "total_data_clusters": total_data_clusters,
            "allocated_clusters": allocated_clusters,
            "unallocated_clusters": max(0, total_data_clusters - allocated_clusters),
        },
        "entries": entries,
        "deleted_count": sum(1 for e in entries if e["is_deleted"]),
        "active_count": sum(1 for e in entries if not e["is_deleted"]),
    }


# ---------------------------------------------------------------------------
# NTFS $MFT Binary Record Parser & Timestomping Detector (Slides 19-34)
# ---------------------------------------------------------------------------

def decode_ntfs_data_runs(run_bytes: bytes) -> List[Dict[str, Any]]:
    """Decode NTFS non-resident $DATA runlist (FileSystem.pptx Slides 32-33).

    Example from course Slide 32: 11 30 10 -> length=0x30 (48 clusters), lcn=0x10 (16).
    Example from course Slide 33: 32 39 01 C5 FE 0B -> length=0x0139, lcn=0x0BFEC5.
    """
    runs: List[Dict[str, Any]] = []
    pos = 0
    prev_lcn = 0
    vcn = 0
    while pos < len(run_bytes):
        header = run_bytes[pos]
        if header == 0x00:
            break
        len_size = header & 0x0F
        off_size = (header >> 4) & 0x0F
        pos += 1
        if pos + len_size + off_size > len(run_bytes):
            break
        cluster_count = int.from_bytes(run_bytes[pos : pos + len_size], "little", signed=False)
        pos += len_size
        if off_size == 0:
            # Sparse run
            lcn_delta = 0
            start_lcn = None
        else:
            lcn_delta = int.from_bytes(run_bytes[pos : pos + off_size], "little", signed=True)
            pos += off_size
            prev_lcn += lcn_delta
            start_lcn = prev_lcn
        runs.append(
            {
                "raw_hex": run_bytes[pos - len_size - off_size - 1 : pos].hex(" ").upper(),
                "start_vcn": vcn,
                "cluster_count": cluster_count,
                "lcn_delta": lcn_delta,
                "start_lcn": start_lcn,
                "is_sparse": off_size == 0,
            }
        )
        vcn += cluster_count
    return runs


def parse_ntfs_mft(mft_bytes: bytes, record_size: int = 1024, cluster_size: int = 4096) -> Dict[str, Any]:
    """Parse raw NTFS $MFT records, decode attributes (0x10, 0x30, 0x80), and detect Timestomping."""
    records: List[Dict[str, Any]] = []
    timestomp_alerts: List[Dict[str, Any]] = []
    total_slots = len(mft_bytes) // record_size

    for idx in range(total_slots):
        raw = bytearray(mft_bytes[idx * record_size : (idx + 1) * record_size])
        if raw[0:4] != b"FILE":
            continue

        usa_offset, usa_count, lsn, seq_num, link_count, first_attr_off, flags, used_size, alloc_size = (
            struct.unpack_from("<HHQHHHHII", raw, 4)
        )
        mft_rec_num = struct.unpack_from("<I", raw, 44)[0] if len(raw) >= 48 else idx

        # Apply Fixup / Update Sequence Array validation (Slide 23)
        fixup_valid = True
        if usa_offset > 0 and usa_count >= 2 and usa_offset + usa_count * 2 <= len(raw):
            usn = raw[usa_offset : usa_offset + 2]
            for s in range(1, usa_count):
                sec_end = s * 512 - 2
                if sec_end + 2 <= len(raw):
                    if raw[sec_end : sec_end + 2] != usn:
                        fixup_valid = False
                    else:
                        raw[sec_end : sec_end + 2] = raw[usa_offset + s * 2 : usa_offset + (s + 1) * 2]

        is_in_use = bool(flags & 0x01)
        is_directory = bool(flags & 0x02)

        si_data: Optional[Dict[str, Any]] = None
        fn_list: List[Dict[str, Any]] = []
        data_attrs: List[Dict[str, Any]] = []

        # Walk attributes
        pos = first_attr_off
        while pos + 8 <= min(used_size, len(raw)):
            attr_type = struct.unpack_from("<I", raw, pos)[0]
            if attr_type == 0xFFFFFFFF or attr_type == 0:
                break
            attr_len = struct.unpack_from("<I", raw, pos + 4)[0]
            if attr_len < 16 or pos + attr_len > len(raw):
                break
            non_resident = raw[pos + 8]
            name_len = raw[pos + 9]
            name_off = struct.unpack_from("<H", raw, pos + 10)[0]
            attr_name = ""
            if name_len > 0 and pos + name_off + name_len * 2 <= pos + attr_len:
                attr_name = raw[pos + name_off : pos + name_off + name_len * 2].decode("utf-16-le", errors="ignore")

            if non_resident == 0:
                content_size, content_off = struct.unpack_from("<IH", raw, pos + 16)
                cstart = pos + content_off
                content = bytes(raw[cstart : cstart + content_size])

                if attr_type == 0x10 and len(content) >= 48:  # $STANDARD_INFORMATION
                    c_ft, m_ft, e_ft, a_ft, dos_perm = struct.unpack_from("<QQQQI", content, 0)
                    si_data = {
                        "created_raw": c_ft,
                        "modified_raw": m_ft,
                        "mft_changed_raw": e_ft,
                        "accessed_raw": a_ft,
                        "created": filetime_to_iso(c_ft),
                        "modified": filetime_to_iso(m_ft),
                        "mft_changed": filetime_to_iso(e_ft),
                        "accessed": filetime_to_iso(a_ft),
                        "dos_permissions": f"0x{dos_perm:08X}",
                    }

                elif attr_type == 0x30 and len(content) >= 66:  # $FILE_NAME
                    parent_ref = struct.unpack_from("<Q", content, 0)[0] & 0x0000FFFFFFFFFFFF
                    c_ft, m_ft, e_ft, a_ft, alloc_sz, real_sz, fn_flags = struct.unpack_from("<QQQQQQI", content, 8)
                    fn_len = content[64]
                    fn_ns = content[65]
                    fname = content[66 : 66 + fn_len * 2].decode("utf-16-le", errors="ignore")
                    fn_list.append(
                        {
                            "parent_mft_ref": parent_ref,
                            "filename": fname,
                            "namespace": fn_ns,
                            "created_raw": c_ft,
                            "modified_raw": m_ft,
                            "mft_changed_raw": e_ft,
                            "accessed_raw": a_ft,
                            "created": filetime_to_iso(c_ft),
                            "modified": filetime_to_iso(m_ft),
                            "mft_changed": filetime_to_iso(e_ft),
                            "accessed": filetime_to_iso(a_ft),
                            "allocated_size": alloc_sz,
                            "real_size": real_sz,
                        }
                    )

                elif attr_type == 0x80:  # Resident $DATA
                    preview = ""
                    try:
                        txt = content[:160].decode("utf-8")
                        preview = txt if all(ch.isprintable() or ch in "\r\n\t" for ch in txt) else content[:32].hex().upper()
                    except UnicodeDecodeError:
                        preview = content[:32].hex().upper()
                    data_attrs.append(
                        {
                            "stream_name": attr_name or "$DATA (default)",
                            "resident": True,
                            "real_size": content_size,
                            "sha256": hashlib.sha256(content).hexdigest(),
                            "preview": preview,
                            "data_runs": [],
                        }
                    )
            else:
                if attr_type == 0x80 and pos + 64 <= pos + attr_len:  # Non-resident $DATA
                    start_vcn, end_vcn, run_off = struct.unpack_from("<QQH", raw, pos + 16)
                    alloc_sz, real_sz, init_sz = struct.unpack_from("<QQQ", raw, pos + 40)
                    run_bytes = bytes(raw[pos + run_off : pos + attr_len])
                    runs = decode_ntfs_data_runs(run_bytes)
                    data_attrs.append(
                        {
                            "stream_name": attr_name or "$DATA (default)",
                            "resident": False,
                            "start_vcn": start_vcn,
                            "end_vcn": end_vcn,
                            "allocated_size": alloc_sz,
                            "real_size": real_sz,
                            "computed_clusters": sum(r["cluster_count"] for r in runs),
                            "computed_bytes": sum(r["cluster_count"] for r in runs) * cluster_size,
                            "data_runs": runs,
                        }
                    )
            pos += attr_len

        primary_fn = fn_list[0] if fn_list else None
        filename = primary_fn["filename"] if primary_fn else f"MFT_Entry_{mft_rec_num}"

        # Timestomping detection ($SI vs $FN MACE comparison — FileSystem.pptx Slide 29)
        anomalies: List[str] = []
        if si_data and primary_fn:
            # Rule 1: $SI Created earlier than $FN Created by > 2 seconds (classic SetFileTime backdating)
            si_c = si_data["created_raw"]
            fn_c = primary_fn["created_raw"]
            if fn_c > 0 and si_c > 0 and (fn_c - si_c) > 2 * 10**7:
                delta_days = (fn_c - si_c) / (1e7 * 86400)
                anomalies.append(
                    f"TIMESTOMP_SUSPECTED: $SI Created ({si_data['created']}) precedes $FN Created "
                    f"({primary_fn['created']}) by {delta_days:.1f} days."
                )
            # Rule 2: $SI Modified earlier than $SI Created
            if si_data["modified_raw"] > 0 and si_c > 0 and si_data["modified_raw"] < si_c - 10**7:
                anomalies.append(
                    f"MACB_ANOMALY: $SI Modified ({si_data['modified']}) is earlier than $SI Created ({si_data['created']})."
                )
            # Rule 3: Zeroed sub-second precision in $SI while $FN retains fractional ticks
            if (si_c % 10**7 == 0) and (fn_c % 10**7 != 0):
                anomalies.append(
                    "PRECISION_ANOMALY: $SI Created has zero sub-second ticks while $FN retains NTFS driver precision."
                )

        has_ads = len(data_attrs) > 1
        if has_ads:
            anomalies.append(f"ALTERNATE_DATA_STREAM: {len(data_attrs)} $DATA streams present.")

        rec_obj = {
            "mft_record_number": mft_rec_num,
            "filename": filename,
            "status": "ALLOCATED" if is_in_use else "DELETED",
            "is_deleted": not is_in_use,
            "is_directory": is_directory,
            "fixup_valid": fixup_valid,
            "sequence_number": seq_num,
            "standard_information": si_data,
            "file_name": primary_fn,
            "data_attributes": data_attrs,
            "anomalies": anomalies,
            "timestomp_flagged": any("TIMESTOMP" in a for a in anomalies),
        }
        records.append(rec_obj)
        if anomalies:
            is_ts = any("TIMESTOMP" in a for a in anomalies)
            timestomp_alerts.append(
                {
                    "mft_record_number": mft_rec_num,
                    "filename": filename,
                    "anomalies": anomalies,
                    "si_created": si_data["created"] if si_data else None,
                    "fn_created": primary_fn["created"] if primary_fn else None,
                    "forensic_note": (
                        "$SI-$FN mismatch is a strong indicator of user-mode SetFileTime() manipulation, "
                        "but must be corroborated with $UsnJrnl, $LogFile, and Prefetch before proving intent."
                        if is_ts
                        else "Named Alternate Data Streams ($DATA) can conceal secondary payloads; inspect stream content and origin."
                    ),
                }
            )

    return {
        "valid": len(records) > 0,
        "filesystem": "NTFS ($MFT)",
        "record_size_bytes": record_size,
        "total_records_parsed": len(records),
        "allocated_count": sum(1 for r in records if not r["is_deleted"]),
        "deleted_count": sum(1 for r in records if r["is_deleted"]),
        "timestomp_alert_count": len(timestomp_alerts),
        "timestomp_alerts": timestomp_alerts,
        "records": records,
    }


def analyze_bitmap(bitmap_bytes: bytes, cluster_size: int = 4096) -> Dict[str, Any]:
    """Parse NTFS $Bitmap (1 bit per cluster; 1=allocated, 0=unallocated — Slide 34)."""
    total = len(bitmap_bytes) * 8
    allocated = 0
    unallocated_runs: List[Tuple[int, int]] = []
    run_start: Optional[int] = None

    for byte_idx, b in enumerate(bitmap_bytes):
        for bit in range(8):
            cidx = byte_idx * 8 + bit
            is_alloc = (b >> bit) & 1
            if is_alloc:
                allocated += 1
                if run_start is not None:
                    unallocated_runs.append((run_start, cidx - 1))
                    run_start = None
            else:
                if run_start is None:
                    run_start = cidx
    if run_start is not None:
        unallocated_runs.append((run_start, total - 1))

    return {
        "total_clusters": total,
        "allocated_clusters": allocated,
        "unallocated_clusters": total - allocated,
        "allocated_ratio": round(allocated / max(1, total), 4),
        "unallocated_bytes": (total - allocated) * cluster_size,
        "unallocated_runs": [{"start": s, "end": e, "length": e - s + 1} for s, e in unallocated_runs[:32]],
    }
