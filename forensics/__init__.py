"""OpenForensics Workbench — Course-aligned Multi-Module Digital Forensics Suite.

Modules:
    - evidence: ISO/IEC 27037 preservation, cryptographic hashing, chain-of-custody,
      and Evidence-to-Claim reporting.
    - filesystem: MBR/GPT, FAT32 deleted entry inspection, and NTFS $MFT parsing
      with $SI vs $FN timestomping detection and Data Run decoding.
    - carving: Signature carving, Classic BGC, Fast-BGC, Hybrid Out-of-Order
      Fragmentation Gap Carving (PNG/ZIP/BMP/JPEG), and JPEG width/orphan analysis.
    - image_forensics: Passive-blind Copy-Move (Hu moments), JPEG 8x8 DCT Blocking
      Artifact Measure (BAM), Resampling periodicity, and JPEG/EXIF header inspection.
    - log_forensics: Web gateway traffic burst analysis (DormSelect model) and
      LLM/AI Agent clock-corrected transaction correlation (R17/R18 model).
"""

__version__ = "1.0.0"
__author__ = "Haoyang Wu (202622080504)"
