# SPDX-License-Identifier: GPL-3.0-or-later
"""Signed case export manifest builder and offline verifier."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from vestara.case.db import CaseWorkspace
from vestara.common.ed25519 import sign_bytes, verify_signature
from vestara.common.hashing import canonical_json_bytes, canonical_json_sha256
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import (
    GENESIS_PREV_HASH,
    CustodyChain,
    compute_checkpoint_message,
    compute_entry_hash,
)

MANIFEST_SCHEMA_VERSION = "vestara.manifest.v1"


@dataclass(frozen=True)
class ManifestVerificationResult:
    valid: bool
    case_id: str | None
    evidence_count: int
    custody_entries_count: int
    manifest_sha256: str | None
    errors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "case_id": self.case_id,
            "evidence_count": self.evidence_count,
            "custody_entries_count": self.custody_entries_count,
            "manifest_sha256": self.manifest_sha256,
            "errors": self.errors,
        }


def export_signed_manifest(
    workspace: CaseWorkspace,
    output_path: Path | str,
) -> dict[str, Any]:
    """Export a signed, self-verifying JSON manifest of the case, evidence, and custody chain."""
    meta = workspace.load_metadata()
    kp = workspace.load_signing_keypair()
    evidence = [e.to_dict() for e in workspace.list_evidence()]

    with workspace.connect() as conn:
        chain = CustodyChain(conn)
        chain_check = chain.verify_chain()
        if not chain_check.valid:
            raise ValueError(
                f"Refusing to export manifest: custody chain failed verification: {chain_check.errors}"
            )
        entries = [e.to_dict() for e in chain.list_entries()]
        checkpoints = [c.to_dict() for c in chain.list_checkpoints()]
        artifacts = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM artifacts ORDER BY collected_at ASC, artifact_id ASC"
            ).fetchall()
        ]
        findings = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM correlation_findings ORDER BY first_seen ASC, finding_id ASC"
            ).fetchall()
        ]

    exported_at = utc_now_iso()
    body = {
        "schema": MANIFEST_SCHEMA_VERSION,
        "exported_at": exported_at,
        "case": meta.to_dict(),
        "evidence_items": evidence,
        "artifacts": artifacts,
        "correlation_findings": findings,
        "custody_journal": entries,
        "custody_checkpoints": checkpoints,
    }
    body_sha256 = canonical_json_sha256(body)
    sig_hex = sign_bytes(kp.private_seed_hex, canonical_json_bytes(body))

    envelope = {
        "manifest": body,
        "integrity": {
            "algorithm": "Ed25519+SHA-256",
            "key_id": kp.key_id,
            "public_key_hex": kp.public_key_hex,
            "manifest_sha256": body_sha256,
            "signature_hex": sig_hex,
        },
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return envelope


def verify_signed_manifest(manifest_path: Path | str) -> ManifestVerificationResult:
    """Verify a signed manifest's Ed25519 signature, SHA-256 digest, and embedded custody chain."""
    errors: list[str] = []
    path = Path(manifest_path)
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return ManifestVerificationResult(
            valid=False,
            case_id=None,
            evidence_count=0,
            custody_entries_count=0,
            manifest_sha256=None,
            errors=[f"Failed to parse manifest JSON: {exc}"],
        )

    body = envelope.get("manifest")
    integrity = envelope.get("integrity")
    if not isinstance(body, dict) or not isinstance(integrity, dict):
        return ManifestVerificationResult(
            valid=False,
            case_id=None,
            evidence_count=0,
            custody_entries_count=0,
            manifest_sha256=None,
            errors=["Manifest missing 'manifest' or 'integrity' object"],
        )

    case_obj = body.get("case", {})
    case_id = case_obj.get("case_id")
    evidence_items = body.get("evidence_items", [])
    entries = body.get("custody_journal", [])
    checkpoints = body.get("custody_checkpoints", [])

    expected_sha = integrity.get("manifest_sha256", "")
    actual_sha = canonical_json_sha256(body)
    if actual_sha != expected_sha:
        errors.append(
            f"Manifest SHA-256 mismatch: expected {expected_sha}, computed {actual_sha}"
        )

    pub_hex = integrity.get("public_key_hex", "")
    sig_hex = integrity.get("signature_hex", "")
    if pub_hex != case_obj.get("public_key_hex"):
        errors.append("Manifest integrity public_key_hex does not match case public_key_hex")

    if not verify_signature(pub_hex, canonical_json_bytes(body), sig_hex):
        errors.append("Invalid Ed25519 signature on manifest body")

    # Verify embedded hash-linked custody chain
    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    seq_to_hash: dict[int, str] = {}
    for entry in entries:
        seq = int(entry.get("seq", -1))
        if seq != expected_seq:
            errors.append(f"Custody sequence mismatch at seq {seq} (expected {expected_seq})")
        prev_hash = str(entry.get("prev_hash", ""))
        if prev_hash != expected_prev:
            errors.append(f"Broken custody link at seq {seq}")
        recomputed = compute_entry_hash(
            seq=seq,
            timestamp=str(entry.get("timestamp", "")),
            actor=str(entry.get("actor", "")),
            action=str(entry.get("action", "")),
            evidence_id=entry.get("evidence_id"),
            details=entry.get("details", {}),
            prev_hash=prev_hash,
        )
        stored = str(entry.get("entry_hash", ""))
        if recomputed != stored:
            errors.append(f"Tampered custody entry at seq {seq}")
        seq_to_hash[seq] = stored
        expected_prev = stored
        expected_seq = seq + 1

    for cp in checkpoints:
        cp_seq = int(cp.get("up_to_seq", -1))
        cp_hash = str(cp.get("entry_hash", ""))
        if seq_to_hash.get(cp_seq) != cp_hash:
            errors.append(f"Checkpoint {cp.get('checkpoint_id')} entry_hash mismatch")
        msg = compute_checkpoint_message(
            case_id=str(case_id),
            up_to_seq=cp_seq,
            entry_hash=cp_hash,
            timestamp=str(cp.get("timestamp", "")),
            key_id=str(cp.get("key_id", "")),
        )
        if not verify_signature(str(cp.get("public_key_hex", "")), msg, str(cp.get("signature_hex", ""))):
            errors.append(f"Invalid checkpoint signature on checkpoint {cp.get('checkpoint_id')}")

    return ManifestVerificationResult(
        valid=len(errors) == 0,
        case_id=case_id,
        evidence_count=len(evidence_items),
        custody_entries_count=len(entries),
        manifest_sha256=actual_sha,
        errors=errors,
    )
