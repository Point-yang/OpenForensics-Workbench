# OpenForensics Workbench v1.0

**A Zero-Dependency Multi-Module Digital Forensics Platform** built for *Advanced Digital Forensics* (UESTC, Fall 2026).

- **Author:** Haoyang Wu (吴浩阳) · Student ID: `202622080504`
- **Repository:** [https://github.com/Point-yang/OpenForensics-Workbench](https://github.com/Point-yang/OpenForensics-Workbench)
- **Runtime Requirements:** Python 3.8+ standard library only (**zero external `pip` dependencies**)

---

## Core Forensic Modules

| Module | File | Capabilities |
| :--- | :--- | :--- |
| **1. Evidence Vault & Chain of Custody** | `forensics/evidence.py` | ISO/IEC 27037 read-only acquisition, SHA-256 / SHA-1 / MD5 verification, custody audit log, Evidence-to-Claim matrix |
| **2. File System & NTFS `$MFT` Inspector** | `forensics/filesystem.py` | MBR/GPT parser, FAT32 DBR/FAT/FDT deleted (`0xE5`) file recovery, NTFS `$MFT` Fixup validation, `$STANDARD_INFORMATION` vs. `$FILE_NAME` **Timestomping** detection, non-resident Data Run decoding & ADS detection, `$Bitmap` analysis |
| **3. Fragmentation Gap Carver & JPEG Lab** | `forensics/carving.py` | Signature carving, Classic-BGC (Garfinkel 2007), Fast-BGC, **Hybrid-OO-BGC** (out-of-order reverse & *k*≤4 multi-fragment carving for PNG/ZIP/BMP), JPEG CRP-5 `SOF0` width repair, and Orphaned JPEG fragment probe (Uzun et al. 2015) |
| **4. Passive-Blind Image Forgery Lab** | `forensics/image_forensics.py` | Pure-Python PNG/BMP codec, Copy-Move Forgery Detection (**Hu's 7 Invariant Moments** + shift-vector clustering), **8×8 DCT Blocking Artifact Measure (BAM)** heatmap, Resampling Periodicity DFT detector, and PRNU-style noise consistency |
| **5. Network Traffic & AI Agent Forensics** | `forensics/log_forensics.py` | DormSelect nginx gateway response-size outcome mapping (`279` vs `56/74`), burst automation detection & gap reporting; AI Agent UTC clock-offset correction (`R17`/`R18`), operation-ID correlation (`COMMIT` vs `ROLLBACK`), and competing-hypothesis verdicts |

---

## Live Web Workbench Screenshots

| Evidence Vault & Chain of Custody | NTFS `$MFT` Timestomping & Data Runs |
| :---: | :---: |
| ![Evidence Vault](docs/screenshots/01_overview_vault.png) | ![NTFS Inspector](docs/screenshots/02_filesystem_ntfs.png) |

| Out-of-Order 3-Fragment Carving (`Hybrid-OO-BGC`) | Passive Image Forgery (CMFD & 8×8 DCT BAM) |
| :---: | :---: |
| ![Out-of-Order Carving](docs/screenshots/03_carving_oo_trifrag.png) | ![BAM Heatmap](docs/screenshots/05_image_bam_heatmap.png) |

---

## Quick Start

```bash
# 1. Regenerate deterministic synthetic forensic corpus
python3 datasets/generate_datasets.py

# 2. Run 14-case fragmentation carving & full-platform benchmarks
python3 benchmarks/run_assignment3_eval.py

# 3. Execute automated unit & integration test suite (8/8 tests)
python3 -m unittest discover -s tests -v

# 4. Launch interactive Web Workbench UI at http://127.0.0.1:8765
python3 cli.py serve --port 8765
```

### CLI Examples

```bash
# Compute ISO/IEC 27037 hashes
python3 cli.py hash datasets/filesystem_corpus/usb_case_fat32.img

# Inspect NTFS $MFT for Timestomping & Data Runs
python3 cli.py fs --type ntfs datasets/filesystem_corpus/ntfs_timestomp.mft

# Carve a 3-fragment out-of-order PNG disk image
python3 cli.py carve --algo hybrid-oo datasets/carving_corpus/12_oo_trifrag_png.raw

# Run passive-blind image forgery analysis
python3 cli.py image datasets/image_corpus/forged_copymove.png

# Reconstruct AI Agent deletion case with clock correction
python3 cli.py agent datasets/log_corpus/agent_case_r17.json

# Analyze DormSelect room-selection gateway logs
python3 cli.py dormselect datasets/log_corpus
```

---

## Empirical Carving Benchmark Summary (14-Case Corpus)

| Algorithm | Contiguous (k=1) | In-Order Bi-Frag | Out-of-Order Bi-Frag | Multi-Frag OO (k=3..4) | Exact SHA-256 Recovery | Total Calls | Runtime |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Signature-Contiguous | 1/1 | 0/7 | 0/3 | 0/3 | **7.1% (1/14)** | 3 | 6.0 ms |
| Classic-BGC | 1/1 | 7/7 | 0/3 | 0/3 | **57.1% (8/14)** | 1,225 | 252.3 ms |
| Fast-BGC | 1/1 | 7/7 | 0/3 | 0/3 | **57.1% (8/14)** | 514 | 132.2 ms |
| **Hybrid-OO-BGC (Ours)** | **1/1** | **7/7** | **3/3** | **3/3** | **100.0% (14/14)** | **454** | **150.6 ms** |

---

## Reports Included

- **Assignment 3 Report:** `docs/Assignment3_Fragmentation_Gap_Carving_202622080504_HaoyangWu.pdf`
- **Final Project Report:** `docs/202622080504_HaoyangWu.pdf`

## License

MIT License — see [LICENSE](LICENSE).
