"""ISO/IEC 27037 Evidence Preservation, Cryptographic Hashing & Claim Tracking.

Implements forensic acquisition metadata, SHA-256 / MD5 digest verification,
read-only working-copy discipline, and structured Evidence-to-Claim tables
separating Observed records, Reported statements, Inferred hypotheses, and Gaps.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


def compute_hashes(path: str, chunk_size: int = 1 << 16) -> Dict[str, Any]:
    """Compute SHA-256, SHA-1, and MD5 digests without modifying file mtime/content."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    total_bytes = 0
    with open(path, "rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            sha256.update(buf)
            sha1.update(buf)
            md5.update(buf)
            total_bytes += len(buf)
    return {
        "path": os.path.abspath(path),
        "filename": os.path.basename(path),
        "size_bytes": total_bytes,
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
    }


def compute_bytes_hashes(data: bytes) -> Dict[str, Any]:
    """Compute cryptographic digests for an in-memory artifact buffer."""
    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


@dataclass
class EvidenceItem:
    evidence_id: str
    label: str
    source_path: str
    size_bytes: int
    sha256: str
    md5: str
    acquired_utc: str
    collector: str = "OpenForensics-Workbench"
    notes: str = ""
    working_copy_path: Optional[str] = None

    def verify(self) -> Dict[str, Any]:
        """Re-hash the preserved artifact to confirm byte-level integrity."""
        target = self.working_copy_path or self.source_path
        if not os.path.exists(target):
            return {
                "evidence_id": self.evidence_id,
                "status": "MISSING",
                "integrity_verified": False,
                "expected_sha256": self.sha256,
                "observed_sha256": None,
            }
        current = compute_hashes(target)
        matched = current["sha256"] == self.sha256
        return {
            "evidence_id": self.evidence_id,
            "status": "VERIFIED" if matched else "MODIFIED",
            "integrity_verified": matched,
            "expected_sha256": self.sha256,
            "observed_sha256": current["sha256"],
            "checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "forensic_note": (
                "Matching SHA-256 supports byte-level content identity; it does not "
                "independently prove provenance, completeness, or legal admissibility."
            ),
        }


@dataclass
class ClaimEntry:
    claim_id: str
    question: str
    claim_statement: str
    evidence_refs: List[str]
    strength: str  # Observed | Reported | Inferred | Supported | Refuted | Insufficient
    limitations: str


@dataclass
class EvidenceVault:
    case_id: str
    investigator: str = "Haoyang Wu (202622080504)"
    created_utc: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    items: List[EvidenceItem] = field(default_factory=list)
    custody_log: List[Dict[str, Any]] = field(default_factory=list)
    claims: List[ClaimEntry] = field(default_factory=list)

    def acquire(
        self,
        source_path: str,
        label: str,
        notes: str = "",
        working_dir: Optional[str] = None,
    ) -> EvidenceItem:
        """Register an evidence source, hash it, and optionally stage a working copy."""
        hashes = compute_hashes(source_path)
        ev_id = f"EX-{len(self.items) + 1:03d}"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        working_copy = None
        if working_dir:
            os.makedirs(working_dir, exist_ok=True)
            working_copy = os.path.join(working_dir, f"{ev_id}_{os.path.basename(source_path)}")
            shutil.copy2(source_path, working_copy)
            wc_hash = compute_hashes(working_copy)["sha256"]
            if wc_hash != hashes["sha256"]:
                raise RuntimeError("Working copy hash mismatch during acquisition.")
        item = EvidenceItem(
            evidence_id=ev_id,
            label=label,
            source_path=os.path.abspath(source_path),
            size_bytes=hashes["size_bytes"],
            sha256=hashes["sha256"],
            md5=hashes["md5"],
            acquired_utc=now,
            collector=self.investigator,
            notes=notes,
            working_copy_path=working_copy,
        )
        self.items.append(item)
        self.custody_log.append(
            {
                "timestamp_utc": now,
                "action": "ACQUIRE",
                "evidence_id": ev_id,
                "actor": self.investigator,
                "sha256": item.sha256,
                "detail": f"Acquired '{label}' ({item.size_bytes} bytes); {notes}".strip("; "),
            }
        )
        return item

    def verify_all(self) -> List[Dict[str, Any]]:
        results = [item.verify() for item in self.items]
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.custody_log.append(
            {
                "timestamp_utc": now,
                "action": "VERIFY_ALL",
                "actor": self.investigator,
                "verified_count": sum(1 for r in results if r["integrity_verified"]),
                "total_count": len(results),
            }
        )
        return results

    def add_claim(
        self,
        question: str,
        claim_statement: str,
        evidence_refs: List[str],
        strength: str,
        limitations: str,
    ) -> ClaimEntry:
        cid = f"C{len(self.claims) + 1}"
        entry = ClaimEntry(
            claim_id=cid,
            question=question,
            claim_statement=claim_statement,
            evidence_refs=evidence_refs,
            strength=strength,
            limitations=limitations,
        )
        self.claims.append(entry)
        return entry

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "investigator": self.investigator,
            "created_utc": self.created_utc,
            "standards_alignment": [
                "ISO/IEC 27037:2012 (Identify, Collect, Acquire, Preserve)",
                "ISO/IEC 27042:2015 (Analyze, Interpret)",
                "NIST SP 800-86 (Forensic Process)",
            ],
            "items": [asdict(i) for i in self.items],
            "custody_log": self.custody_log,
            "claims": [asdict(c) for c in self.claims],
        }

    def export_json(self, output_path: str) -> str:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
        return output_path
