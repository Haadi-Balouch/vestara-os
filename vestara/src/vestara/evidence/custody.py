# SPDX-License-Identifier: GPL-3.0-or-later
"""Hash-linked chain-of-custody journal with Ed25519 signed checkpoints (F5 hardened)."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any

from vestara.common.ed25519 import (
    SigningKeyPair,
    TrustedKeyStore,
    compute_public_key_fingerprint,
    sign_bytes,
    verify_signature,
)
from vestara.common.hashing import canonical_json_bytes, canonical_json_sha256
from vestara.common.time import utc_now_iso

GENESIS_PREV_HASH = "0" * 64

# Explicit F5 verification states:
STATUS_VALID_AND_TRUSTED = "VALID_AND_TRUSTED"
STATUS_VALID_UNTRUSTED_KEY = "VALID_UNTRUSTED_KEY"
STATUS_MODIFIED_CUSTODY_CHAIN = "MODIFIED_CUSTODY_CHAIN"
STATUS_UNCHECKPOINTED_TAIL = "UNCHECKPOINTED_TAIL"
STATUS_MISSING_OR_INVALID_CHECKPOINT = "MISSING_OR_INVALID_CHECKPOINT"


@dataclass(frozen=True)
class CustodyEntry:
    seq: int
    timestamp: str
    actor: str
    action: str
    evidence_id: str | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "evidence_id": self.evidence_id,
            "details": self.details,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True)
class CustodyCheckpoint:
    checkpoint_id: int
    up_to_seq: int
    entry_hash: str
    timestamp: str
    key_id: str
    public_key_hex: str
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkpoint_id": self.checkpoint_id,
            "up_to_seq": self.up_to_seq,
            "entry_hash": self.entry_hash,
            "timestamp": self.timestamp,
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
        }


@dataclass(frozen=True)
class CustodyVerificationResult:
    valid: bool
    status: str
    trusted_signer: bool
    entries_checked: int
    checkpoints_checked: int
    uncheckpointed_tail_count: int
    head_hash: str | None
    signing_key_fingerprint: str | None
    errors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "trusted_signer": self.trusted_signer,
            "entries_checked": self.entries_checked,
            "checkpoints_checked": self.checkpoints_checked,
            "uncheckpointed_tail_count": self.uncheckpointed_tail_count,
            "head_hash": self.head_hash,
            "signing_key_fingerprint": self.signing_key_fingerprint,
            "errors": self.errors,
        }


def compute_entry_hash(
    seq: int,
    timestamp: str,
    actor: str,
    action: str,
    evidence_id: str | None,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    """Compute the deterministic SHA-256 digest for a custody journal entry."""
    payload = {
        "seq": seq,
        "timestamp": timestamp,
        "actor": actor,
        "action": action,
        "evidence_id": evidence_id,
        "details": details,
        "prev_hash": prev_hash,
    }
    return canonical_json_sha256(payload)


def compute_checkpoint_message(
    case_id: str,
    up_to_seq: int,
    entry_hash: str,
    timestamp: str,
    key_id: str,
) -> bytes:
    """Return the canonical byte payload signed by an Ed25519 checkpoint."""
    return canonical_json_bytes(
        {
            "domain": "vestara.custody.checkpoint.v1",
            "case_id": case_id,
            "up_to_seq": up_to_seq,
            "entry_hash": entry_hash,
            "timestamp": timestamp,
            "key_id": key_id,
        }
    )


class CustodyChain:
    """Operates on the hash-linked custody journal in a case SQLite connection."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def append_entry(
        self,
        actor: str,
        action: str,
        evidence_id: str | None = None,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> CustodyEntry:
        ts = timestamp or utc_now_iso()
        details_obj = details or {}
        last = self.conn.execute(
            "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if last is None:
            next_seq = 1
            prev_hash = GENESIS_PREV_HASH
        else:
            next_seq = int(last["seq"]) + 1
            prev_hash = str(last["entry_hash"])

        entry_hash = compute_entry_hash(
            seq=next_seq,
            timestamp=ts,
            actor=actor,
            action=action,
            evidence_id=evidence_id,
            details=details_obj,
            prev_hash=prev_hash,
        )
        details_json = canonical_json_bytes(details_obj).decode("utf-8")
        self.conn.execute(
            """
            INSERT INTO custody_journal
                (seq, timestamp, actor, action, evidence_id, details_json, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                ts,
                actor,
                action,
                evidence_id,
                details_json,
                prev_hash,
                entry_hash,
            ),
        )
        return CustodyEntry(
            seq=next_seq,
            timestamp=ts,
            actor=actor,
            action=action,
            evidence_id=evidence_id,
            details=details_obj,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def create_checkpoint(
        self,
        keypair: SigningKeyPair,
        timestamp: str | None = None,
    ) -> CustodyCheckpoint:
        ts = timestamp or utc_now_iso()
        case_row = self.conn.execute(
            "SELECT case_id FROM case_metadata LIMIT 1"
        ).fetchone()
        if case_row is None:
            raise ValueError("Cannot create checkpoint before case_metadata is initialised")
        case_id = str(case_row["case_id"])

        head = self.conn.execute(
            "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if head is None:
            raise ValueError("Cannot create checkpoint on an empty custody journal")

        up_to_seq = int(head["seq"])
        entry_hash = str(head["entry_hash"])
        msg = compute_checkpoint_message(
            case_id=case_id,
            up_to_seq=up_to_seq,
            entry_hash=entry_hash,
            timestamp=ts,
            key_id=keypair.key_id,
        )
        sig_hex = sign_bytes(keypair.private_seed_hex, msg)
        cur = self.conn.execute(
            """
            INSERT INTO custody_checkpoints
                (up_to_seq, entry_hash, timestamp, key_id, public_key_hex, signature_hex)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                up_to_seq,
                entry_hash,
                ts,
                keypair.key_id,
                keypair.public_key_hex,
                sig_hex,
            ),
        )
        return CustodyCheckpoint(
            checkpoint_id=int(cur.lastrowid),
            up_to_seq=up_to_seq,
            entry_hash=entry_hash,
            timestamp=ts,
            key_id=keypair.key_id,
            public_key_hex=keypair.public_key_hex,
            signature_hex=sig_hex,
        )

    def list_entries(self) -> list[CustodyEntry]:
        rows = self.conn.execute(
            "SELECT * FROM custody_journal ORDER BY seq ASC"
        ).fetchall()
        entries: list[CustodyEntry] = []
        for r in rows:
            entries.append(
                CustodyEntry(
                    seq=int(r["seq"]),
                    timestamp=r["timestamp"],
                    actor=r["actor"],
                    action=r["action"],
                    evidence_id=r["evidence_id"],
                    details=json.loads(r["details_json"]),
                    prev_hash=r["prev_hash"],
                    entry_hash=r["entry_hash"],
                )
            )
        return entries

    def list_checkpoints(self) -> list[CustodyCheckpoint]:
        rows = self.conn.execute(
            "SELECT * FROM custody_checkpoints ORDER BY checkpoint_id ASC"
        ).fetchall()
        return [
            CustodyCheckpoint(
                checkpoint_id=int(r["checkpoint_id"]),
                up_to_seq=int(r["up_to_seq"]),
                entry_hash=r["entry_hash"],
                timestamp=r["timestamp"],
                key_id=r["key_id"],
                public_key_hex=r["public_key_hex"],
                signature_hex=r["signature_hex"],
            )
            for r in rows
        ]

    def verify_chain(
        self,
        trusted_pubkey: str | Path | None = None,
        trust_store: TrustedKeyStore | None = None,
    ) -> CustodyVerificationResult:
        chain_errors: list[str] = []
        checkpoint_errors: list[str] = []

        case_row = self.conn.execute(
            "SELECT case_id, key_id, public_key_hex FROM case_metadata LIMIT 1"
        ).fetchone()
        if case_row is None:
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_MODIFIED_CUSTODY_CHAIN,
                trusted_signer=False,
                entries_checked=0,
                checkpoints_checked=0,
                uncheckpointed_tail_count=0,
                head_hash=None,
                signing_key_fingerprint=None,
                errors=["Missing case_metadata row"],
            )
        case_id = str(case_row["case_id"])
        expected_key_id = str(case_row["key_id"])
        expected_pub = str(case_row["public_key_hex"])
        try:
            key_fp = compute_public_key_fingerprint(expected_pub)
        except ValueError:
            key_fp = None

        rows = self.conn.execute(
            "SELECT * FROM custody_journal ORDER BY seq ASC"
        ).fetchall()
        if not rows:
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_MODIFIED_CUSTODY_CHAIN,
                trusted_signer=False,
                entries_checked=0,
                checkpoints_checked=0,
                uncheckpointed_tail_count=0,
                head_hash=None,
                signing_key_fingerprint=key_fp,
                errors=["Custody journal is empty"],
            )

        expected_seq = 1
        expected_prev = GENESIS_PREV_HASH
        seq_to_hash: dict[int, str] = {}
        head_hash: str | None = None
        max_seq = 0

        for r in rows:
            seq = int(r["seq"])
            max_seq = max(max_seq, seq)
            if seq != expected_seq:
                chain_errors.append(
                    f"Sequence gap or out-of-order entry: expected seq {expected_seq}, found {seq}"
                )
            prev_hash = str(r["prev_hash"])
            if prev_hash != expected_prev:
                chain_errors.append(
                    f"Broken hash link at seq {seq}: prev_hash={prev_hash} != expected {expected_prev}"
                )
            try:
                details = json.loads(r["details_json"])
            except json.JSONDecodeError as exc:
                chain_errors.append(f"Corrupt details_json at seq {seq}: {exc}")
                details = {}

            recomputed = compute_entry_hash(
                seq=seq,
                timestamp=str(r["timestamp"]),
                actor=str(r["actor"]),
                action=str(r["action"]),
                evidence_id=r["evidence_id"],
                details=details,
                prev_hash=prev_hash,
            )
            stored_hash = str(r["entry_hash"])
            if recomputed != stored_hash:
                chain_errors.append(
                    f"Tampered entry at seq {seq}: recomputed hash {recomputed} != stored {stored_hash}"
                )
            seq_to_hash[seq] = stored_hash
            expected_prev = stored_hash
            expected_seq = seq + 1
            head_hash = stored_hash

        checkpoints = self.list_checkpoints()
        if not checkpoints:
            checkpoint_errors.append("No signed custody checkpoints present in case")

        max_cp_seq = 0
        for cp in checkpoints:
            max_cp_seq = max(max_cp_seq, cp.up_to_seq)
            if cp.key_id != expected_key_id or cp.public_key_hex != expected_pub:
                checkpoint_errors.append(
                    f"Checkpoint {cp.checkpoint_id} uses unexpected key {cp.key_id}"
                )
            journal_hash = seq_to_hash.get(cp.up_to_seq)
            if journal_hash is None:
                checkpoint_errors.append(
                    f"Checkpoint {cp.checkpoint_id} references non-existent seq {cp.up_to_seq}"
                )
            elif journal_hash != cp.entry_hash:
                chain_errors.append(
                    f"Checkpoint {cp.checkpoint_id} entry_hash mismatch at seq {cp.up_to_seq}: "
                    f"{cp.entry_hash} != journal {journal_hash}"
                )
            msg = compute_checkpoint_message(
                case_id=case_id,
                up_to_seq=cp.up_to_seq,
                entry_hash=cp.entry_hash,
                timestamp=cp.timestamp,
                key_id=cp.key_id,
            )
            if not verify_signature(cp.public_key_hex, msg, cp.signature_hex):
                checkpoint_errors.append(
                    f"Invalid Ed25519 signature on checkpoint {cp.checkpoint_id} (seq {cp.up_to_seq})"
                )

        # Evaluate F5 status priority:
        # 1. Modified chain
        if chain_errors:
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_MODIFIED_CUSTODY_CHAIN,
                trusted_signer=False,
                entries_checked=len(rows),
                checkpoints_checked=len(checkpoints),
                uncheckpointed_tail_count=max(0, max_seq - max_cp_seq),
                head_hash=head_hash,
                signing_key_fingerprint=key_fp,
                errors=chain_errors + checkpoint_errors,
            )

        # 2. Missing or invalid checkpoint
        if checkpoint_errors:
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_MISSING_OR_INVALID_CHECKPOINT,
                trusted_signer=False,
                entries_checked=len(rows),
                checkpoints_checked=len(checkpoints),
                uncheckpointed_tail_count=max(0, max_seq - max_cp_seq),
                head_hash=head_hash,
                signing_key_fingerprint=key_fp,
                errors=checkpoint_errors,
            )

        # 3. Uncheckpointed tail (entries added after the last signed checkpoint)
        uncheckpointed_tail = max(0, max_seq - max_cp_seq)
        if uncheckpointed_tail > 0:
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_UNCHECKPOINTED_TAIL,
                trusted_signer=False,
                entries_checked=len(rows),
                checkpoints_checked=len(checkpoints),
                uncheckpointed_tail_count=uncheckpointed_tail,
                head_hash=head_hash,
                signing_key_fingerprint=key_fp,
                errors=[
                    f"Custody journal has {uncheckpointed_tail} uncheckpointed tail "
                    f"entry/entries after last signed checkpoint (seq {max_cp_seq} < head seq {max_seq})"
                ],
            )

        # 4. Evaluate signer key trust (F5)
        store = trust_store or TrustedKeyStore()
        trust_state, trust_err = store.evaluate_key_trust(
            expected_pub, explicit_trusted_pubkey=trusted_pubkey
        )
        if trust_state == "REVOKED":
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_MISSING_OR_INVALID_CHECKPOINT,
                trusted_signer=False,
                entries_checked=len(rows),
                checkpoints_checked=len(checkpoints),
                uncheckpointed_tail_count=0,
                head_hash=head_hash,
                signing_key_fingerprint=key_fp,
                errors=[trust_err or "Signing key is revoked"],
            )

        if trust_state == "TRUSTED":
            return CustodyVerificationResult(
                valid=True,
                status=STATUS_VALID_AND_TRUSTED,
                trusted_signer=True,
                entries_checked=len(rows),
                checkpoints_checked=len(checkpoints),
                uncheckpointed_tail_count=0,
                head_hash=head_hash,
                signing_key_fingerprint=key_fp,
                errors=[],
            )

        # Untrusted key: if the caller explicitly required a specific trusted pubkey
        # and it did not match, `valid` is False; otherwise `valid` is True (self-consistent)
        # while `status` is explicitly `VALID_UNTRUSTED_KEY` and `trusted_signer` is False.
        if trusted_pubkey is not None and trust_err:
            return CustodyVerificationResult(
                valid=False,
                status=STATUS_VALID_UNTRUSTED_KEY,
                trusted_signer=False,
                entries_checked=len(rows),
                checkpoints_checked=len(checkpoints),
                uncheckpointed_tail_count=0,
                head_hash=head_hash,
                signing_key_fingerprint=key_fp,
                errors=[trust_err],
            )

        return CustodyVerificationResult(
            valid=True,
            status=STATUS_VALID_UNTRUSTED_KEY,
            trusted_signer=False,
            entries_checked=len(rows),
            checkpoints_checked=len(checkpoints),
            uncheckpointed_tail_count=0,
            head_hash=head_hash,
            signing_key_fingerprint=key_fp,
            errors=[],
        )
