# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line entry point for the VESTARA OS DFIR toolkit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile

from vestara import __version__
from vestara.case.db import CaseWorkspace
from vestara.common.ed25519 import TrustedKeyStore
from vestara.correlation.engine import CorrelationEngine
from vestara.dashboard.server import create_dashboard_server, create_workstation_server
from vestara.diagnostics.doctor import run_system_diagnostics
from vestara.evidence.commit_recovery import (
    InconsistentRecoveryStateError,
    RecoveryAction,
    recover_interrupted_acquisitions,
)
from vestara.evidence.custody import CustodyChain
from vestara.evidence.durability import CaseLockError, UnsafeEvidencePathError
from vestara.evidence.e01_acquire import (
    AcquisitionNotCommittedError,
    DEFAULT_SEGMENT_BYTES,
    E01AcquisitionConfig,
    IndeterminateAcquisitionCommitError,
    acquire_e01_into_case,
)
from vestara.evidence.e01_verify import (
    DEFAULT_SYSTEM_LAUNCHER_PATH,
    DEFAULT_SYSTEM_SHIM_PATH,
    E01VerificationReport,
)
from vestara.evidence.ewf_hashing import DEFAULT_MAX_ERROR_RANGES
from vestara.evidence.manifest import export_signed_manifest, verify_signed_manifest
from vestara.evidence.protection import (
    EvidenceProtectionError,
    check_device_protection,
    designate_device_protected,
)
from vestara.evidence.verify import (
    RawAcquisitionInputError,
    acquire_into_case,
    verify_evidence_image,
)
from vestara.orchestrator.collectors.live_ssh.collector import LiveSshCollector
from vestara.orchestrator.playbook import load_playbook
from vestara.orchestrator.runner import PlaybookRunner
from vestara.reporting.report import export_case_report_package


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vestara",
        description="VESTARA OS DFIR toolkit",
    )
    parser.add_argument(
        "--version", action="version", version=f"vestara {__version__}"
    )

    sub = parser.add_subparsers(dest="command")

    # ---- vestara case -------------------------------------------------------
    case_p = sub.add_parser("case", help="Case workspace management")
    case_sub = case_p.add_subparsers(dest="case_cmd", required=True)

    c_init = case_sub.add_parser("init", help="Initialise a new case workspace")
    c_init.add_argument("case_dir", help="Path to the new case directory")
    c_init.add_argument("--case-id", required=True, help="Unique case identifier")
    c_init.add_argument("--examiner", required=True, help="Examiner name or handle")
    c_init.add_argument("--title", default="", help="Human-readable case title")
    c_init.add_argument("--description", default="", help="Optional case description")

    c_info = case_sub.add_parser("info", help="Print case metadata and evidence summary")
    c_info.add_argument("case_dir", help="Path to the case directory")

    c_mig = case_sub.add_parser(
        "migrate",
        help="Atomically migrate a Schema v1/v2 case database to Schema v3",
    )
    c_mig.add_argument("case_dir", help="Path to the case directory")
    c_mig.add_argument(
        "--verify-files",
        action="store_true",
        help="Compute physical SHA-256 and BLAKE2b hashes of migrated raw files during migration",
    )
    c_mig.add_argument(
        "--quarantine-anomalies",
        action="store_true",
        help="Quarantine symlink/traversal/outside-evidence rows instead of aborting migration",
    )
    c_mig.add_argument(
        "--trusted-pubkey",
        default=None,
        help="Optional path to a trusted .ed25519.pub file or 64-char hex public key",
    )
    c_mig.add_argument(
        "--allow-unauthenticated-custody",
        action="store_true",
        help="Allow migration as DB-only provenance even if custody verification fails",
    )

    c_rec = case_sub.add_parser(
        "recover",
        help="Recover interrupted or indeterminate E01 acquisitions in a case workspace",
    )
    c_rec.add_argument("case_dir", help="Path to the case directory")
    c_rec.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")
    c_rec.add_argument(
        "--trusted-pubkey",
        default=None,
        help="Optional path to a trusted .ed25519.pub file or 64-char hex public key",
    )
    c_rec.add_argument(
        "--verify-segment-digests",
        action="store_true",
        help="Re-hash physical segment descriptors during commit reconciliation",
    )
    c_rec.add_argument(
        "--fail-on-inconsistent",
        action="store_true",
        help="Fail immediately if any inconsistent recovery state is detected",
    )

    # ---- vestara evidence ---------------------------------------------------
    ev_p = sub.add_parser("evidence", help="Evidence protection, acquisition and verification")
    ev_sub = ev_p.add_subparsers(dest="ev_cmd", required=True)

    ev_chk = ev_sub.add_parser(
        "check-protection",
        help="Check kernel read-only and VESTARA evidence protection status of a block device",
    )
    ev_chk.add_argument("device", help="Block device path or name (e.g. /dev/sdb)")
    ev_chk.add_argument(
        "--sysfs-root",
        default="/sys",
        help="Sysfs mount point (default: /sys)",
    )

    ev_prot = ev_sub.add_parser(
        "protect",
        help="Designate a block device as irreversible read-only evidence in the VESTARA kernel",
    )
    ev_prot.add_argument("device", help="Block device path or name (e.g. /dev/sdb)")
    ev_prot.add_argument(
        "--sysfs-root",
        default="/sys",
        help="Sysfs mount point (default: /sys)",
    )

    ev_acq = ev_sub.add_parser(
        "acquire",
        help="Acquire a protected device or test image into a case workspace",
    )
    ev_acq.add_argument("case_dir", help="Path to the case directory")
    ev_acq.add_argument("source", help="Source device or image file path")
    ev_acq.add_argument("--evidence-id", required=True, help="Evidence identifier (e.g. EV-001)")
    ev_acq.add_argument("--label", required=True, help="Short description of the evidence")
    ev_acq.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")
    ev_acq.add_argument(
        "--require-block-protection",
        action="store_true",
        help="Require sysfs block-device protection even for non-/dev/ paths",
    )
    ev_acq.add_argument(
        "--sysfs-root",
        default="/sys",
        help="Sysfs mount point (default: /sys)",
    )
    ev_acq.add_argument(
        "--format",
        choices=("raw", "e01"),
        default="raw",
        help="Evidence image format: 'raw' (default) or 'e01'",
    )
    ev_acq.add_argument(
        "--compression",
        choices=("none", "fast", "best"),
        default=None,
        help="[E01 only] Compression level (default: fast)",
    )
    ev_acq.add_argument(
        "--empty-block-compression",
        action="store_true",
        help="[E01 only] Enable EWF empty-block compression",
    )
    ev_acq.add_argument(
        "--max-segment-bytes",
        type=int,
        default=None,
        help=f"[E01 only] Maximum E01 segment size in bytes (default: {DEFAULT_SEGMENT_BYTES})",
    )
    ev_acq.add_argument(
        "--error-policy",
        choices=("abort", "zero-continue"),
        default=None,
        help="[E01 only] Read-error policy: 'abort' (default) or 'zero-continue'",
    )
    ev_acq.add_argument(
        "--max-error-ranges",
        type=int,
        default=None,
        help=f"[E01 only] Maximum bad-sector error ranges cap (default: {DEFAULT_MAX_ERROR_RANGES})",
    )
    ev_acq.add_argument(
        "--verify-scratch-dir",
        default=None,
        help="[E01 only] Directory for Step 11 isolated verification snapshot scratch",
    )
    ev_acq.add_argument(
        "--shim-path",
        default=None,
        help=f"[E01 only] Path to libvestara_ewf_shim.so (default: {DEFAULT_SYSTEM_SHIM_PATH})",
    )
    ev_acq.add_argument(
        "--launcher-path",
        default=None,
        help=f"[E01 only] Path to vestara_ewf_sandbox_launcher (default: {DEFAULT_SYSTEM_LAUNCHER_PATH})",
    )
    ev_acq.add_argument(
        "--expected-shim-sha256",
        default=None,
        help="[E01 only] Expected 64-hex SHA-256 of libvestara_ewf_shim.so",
    )
    ev_acq.add_argument(
        "--expected-launcher-sha256",
        default=None,
        help="[E01 only] Expected 64-hex SHA-256 of vestara_ewf_sandbox_launcher",
    )
    ev_acq.add_argument(
        "--allow-degraded-no-diskseq",
        action="store_true",
        help="[E01 only] Allow degraded block identity when kernel lacks BLKGETDISKSEQ",
    )
    ev_acq.add_argument(
        "--allow-volatile-destination",
        action="store_true",
        help="[E01 only] Allow volatile filesystems (e.g. tmpfs) as destination/scratch",
    )
    ev_acq.add_argument(
        "--allow-standard-ro-fallback",
        action="store_true",
        help="[E01 only] Allow degraded standard block read-only fallback when kernel latch is unavailable",
    )
    ev_acq.add_argument(
        "--confirm-degraded-source-protection",
        action="store_true",
        help="[E01 only] Explicit confirmation required alongside --allow-standard-ro-fallback",
    )
    ev_acq.add_argument(
        "--notes",
        default=None,
        help="[E01 only] Optional examiner notes embedded in E01 header",
    )

    ev_ver = ev_sub.add_parser(
        "verify",
        help="Re-hash an evidence image, detect tampering, and record in custody journal",
    )
    ev_ver.add_argument("case_dir", help="Path to the case directory")
    ev_ver.add_argument("evidence_id", help="Evidence identifier (e.g. EV-001)")
    ev_ver.add_argument(
        "--image",
        default=None,
        help="Optional override path to verify a copy against the recorded hash (raw only)",
    )
    ev_ver.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")
    ev_ver.add_argument(
        "--trusted-pubkey",
        default=None,
        help="Optional path to a trusted .ed25519.pub file or 64-char hex public key",
    )
    ev_ver.add_argument(
        "--verify-scratch-dir",
        default=None,
        help="[E01 only] Directory for isolated verification snapshot scratch",
    )
    ev_ver.add_argument(
        "--shim-path",
        default=None,
        help=f"[E01 only] Path to libvestara_ewf_shim.so (default: {DEFAULT_SYSTEM_SHIM_PATH})",
    )
    ev_ver.add_argument(
        "--launcher-path",
        default=None,
        help=f"[E01 only] Path to vestara_ewf_sandbox_launcher (default: {DEFAULT_SYSTEM_LAUNCHER_PATH})",
    )
    ev_ver.add_argument(
        "--expected-shim-sha256",
        default=None,
        help="[E01 only] Expected 64-hex SHA-256 of libvestara_ewf_shim.so",
    )
    ev_ver.add_argument(
        "--expected-launcher-sha256",
        default=None,
        help="[E01 only] Expected 64-hex SHA-256 of vestara_ewf_sandbox_launcher",
    )
    ev_ver.add_argument(
        "--read-only",
        action="store_true",
        help="Verify strictly read-only using public keys without mutating SQLite/custody or requiring private key",
    )
    ev_ver.add_argument(
        "--allow-untrusted-key",
        action="store_true",
        help="[Raw only] Allow verification when signer key is not in TrustedKeyStore (never marks authenticated_custody)",
    )

    # ---- vestara custody ----------------------------------------------------
    cust_p = sub.add_parser("custody", help="Chain-of-custody journal verification")
    cust_sub = cust_p.add_subparsers(dest="cust_cmd", required=True)

    cust_ver = cust_sub.add_parser(
        "verify",
        help="Verify hash links and Ed25519 checkpoints of a case's custody journal",
    )
    cust_ver.add_argument("case_dir", help="Path to the case directory")
    cust_ver.add_argument(
        "--trusted-pubkey",
        default=None,
        help="Optional path to a trusted .ed25519.pub file or 64-char hex public key",
    )
    cust_ver.add_argument(
        "--allow-untrusted-key",
        action="store_true",
        help="Return exit 0 for cryptographically self-consistent journals signed by an untrusted key",
    )

    # ---- vestara manifest ---------------------------------------------------
    man_p = sub.add_parser("manifest", help="Signed case export manifests")
    man_sub = man_p.add_subparsers(dest="man_cmd", required=True)

    man_exp = man_sub.add_parser(
        "export",
        help="Export a signed JSON manifest of the case, evidence and custody chain",
    )
    man_exp.add_argument("case_dir", help="Path to the case directory")
    man_exp.add_argument("output", help="Destination manifest JSON file path")

    man_ver = man_sub.add_parser(
        "verify",
        help="Verify a signed JSON manifest offline",
    )
    man_ver.add_argument("manifest_path", help="Path to the manifest JSON file")
    man_ver.add_argument(
        "--trusted-pubkey",
        default=None,
        help="Optional path to a trusted .ed25519.pub file or 64-char hex public key",
    )
    man_ver.add_argument(
        "--allow-untrusted-key",
        action="store_true",
        help="Return exit 0 for cryptographically self-consistent manifests signed by an untrusted key",
    )

    # ---- vestara trust ------------------------------------------------------
    tr_p = sub.add_parser("trust", help="Manage trusted Ed25519 signer public keys")
    tr_sub = tr_p.add_subparsers(dest="tr_cmd", required=True)

    tr_add = tr_sub.add_parser("add", help="Register a trusted public key (.pub file or hex)")
    tr_add.add_argument("pubkey", help="Path to .ed25519.pub file or 64-char hex public key")
    tr_add.add_argument("--label", default="", help="Optional examiner or key label")

    tr_Sub_list = tr_sub.add_parser("list", help="List registered trusted keys")  # noqa: F841

    tr_rev = tr_sub.add_parser("revoke", help="Revoke a key in the trusted key store")
    tr_rev.add_argument("key_id", help="16-char key ID or fingerprint prefix to revoke")

    # ---- vestara playbook ---------------------------------------------------
    pb_p = sub.add_parser("playbook", help="Execute offline or live-SSH investigation playbooks")
    pb_sub = pb_p.add_subparsers(dest="pb_cmd", required=True)

    pb_off = pb_sub.add_parser(
        "run-offline",
        help="Run an offline playbook against a read-only mounted filesystem tree",
    )
    pb_off.add_argument("case_dir", help="Path to the case directory")
    pb_off.add_argument("playbook", help="Path to the offline playbook YAML file")
    pb_off.add_argument("mounted_root", help="Path to the mounted root directory")
    pb_off.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")

    pb_live = pb_sub.add_parser(
        "run-live",
        help="Run a live-host triage playbook over SSH",
    )
    pb_live.add_argument("case_dir", help="Path to the case directory")
    pb_live.add_argument("playbook", help="Path to the live playbook YAML file")
    pb_live.add_argument("host", help="Target hostname or IP")
    pb_live.add_argument("--user", default="root", help="SSH username (default: root)")
    pb_live.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    pb_live.add_argument("--identity-file", default=None, help="Optional SSH private key path")
    pb_live.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")

    # ---- vestara correlate --------------------------------------------------
    corr_p = sub.add_parser(
        "correlate",
        help="Normalise collected artefacts into a UTC timeline and run MITRE ATT&CK rules",
    )
    corr_p.add_argument("case_dir", help="Path to the case directory")
    corr_p.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")

    # ---- vestara report -----------------------------------------------------
    rep_p = sub.add_parser(
        "report",
        help="Export a self-contained HTML forensic report and signed manifest package",
    )
    rep_p.add_argument("case_dir", help="Path to the case directory")
    rep_p.add_argument("output_dir", help="Destination directory for report.html and manifest.json")
    rep_p.add_argument("--actor", default="", help="Actor name (defaults to case examiner)")

    # ---- vestara dashboard / workstation ------------------------------------
    dash_p = sub.add_parser(
        "dashboard",
        help="Launch the local-only (127.0.0.1) VESTARA Forensic Workstation GUI",
    )
    dash_p.add_argument(
        "case_dir",
        nargs="?",
        default=None,
        help="Optional path to an initial case directory",
    )
    dash_p.add_argument(
        "--cases-root",
        default=None,
        help="Directory to scan for VESTARA case workspaces (e.g. /cases)",
    )
    dash_p.add_argument("--port", type=int, default=8484, help="Local port (default: 8484)")
    dash_p.add_argument(
        "--read-only",
        action="store_true",
        help="Start workstation in strict read-only peer verification mode (blocks mutating POST actions)",
    )
    dash_p.add_argument(
        "--open-browser",
        action="store_true",
        help="Attempt to open the local workstation URL in the default browser",
    )
    dash_p.add_argument(
        "--no-print-token",
        action="store_true",
        help="Do not print the raw session token to stdout (rely solely on the 0600 token file)",
    )

    ws_p = sub.add_parser(
        "workstation",
        help="Launch the local-only (127.0.0.1) VESTARA Forensic Workstation GUI",
    )
    ws_p.add_argument(
        "--case-dir",
        default=None,
        help="Optional path to an initial case directory",
    )
    ws_p.add_argument(
        "--cases-root",
        default=None,
        help="Directory to scan for VESTARA case workspaces (e.g. /cases)",
    )
    ws_p.add_argument("--port", type=int, default=8484, help="Local port (default: 8484)")
    ws_p.add_argument(
        "--read-only",
        action="store_true",
        help="Start workstation in strict read-only peer verification mode (blocks mutating POST actions)",
    )
    ws_p.add_argument(
        "--open-browser",
        action="store_true",
        help="Attempt to open the local workstation URL in the default browser",
    )
    ws_p.add_argument(
        "--no-print-token",
        action="store_true",
        help="Do not print the raw session token to stdout (rely solely on the 0600 token file)",
    )

    # ---- vestara doctor -----------------------------------------------------
    doc_p = sub.add_parser(
        "doctor",
        help="Run non-destructive system and security posture diagnostics",
    )
    doc_p.add_argument(
        "--sysfs-root",
        default="/sys",
        help="Sysfs mount point (default: /sys)",
    )
    doc_p.add_argument(
        "--proc-root",
        default="/proc",
        help="Procfs mount point (default: /proc)",
    )

    return parser


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, sort_keys=True))


def _commit_result_to_dict(res: object) -> dict[str, object]:
    return {
        "evidence_id": getattr(res, "evidence_id", None),
        "outcome": getattr(getattr(res, "outcome", None), "value", None),
        "reason": getattr(res, "reason", None),
        "commit_intent_relpath": getattr(res, "commit_intent_relpath", None),
        "indeterminate_marker_relpath": getattr(res, "indeterminate_marker_relpath", None),
        "quarantined_relpath": getattr(res, "quarantined_relpath", None),
        "pending_db_marker_relpath": getattr(res, "pending_db_marker_relpath", None),
        "wal_checkpoint_warning": getattr(res, "wal_checkpoint_warning", None),
    }


def _recovery_report_to_dict(report: object) -> dict[str, object]:
    items = []
    for item in getattr(report, "items", ()):
        items.append(
            {
                "evidence_id": item.evidence_id,
                "outcome": item.outcome.value,
                "action": item.action.value,
                "reason": item.reason,
                "error_code": item.error_code,
                "error_type": item.error_type,
                "quarantined_relpaths": list(item.quarantined_relpaths),
                "segment_digests_verified": item.segment_digests_verified,
            }
        )
    return {
        "case_dir": getattr(report, "case_dir", ""),
        "cleaned_temp_markers": list(getattr(report, "cleaned_temp_markers", ())),
        "items": items,
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    try:
        if args.command == "case":
            if args.case_cmd == "init":
                ws, kp = CaseWorkspace.initialize(
                    root_dir=args.case_dir,
                    case_id=args.case_id,
                    examiner=args.examiner,
                    title=args.title,
                    description=args.description,
                )
                _print_json(
                    {
                        "status": "initialised",
                        "case_dir": str(ws.root_dir),
                        "case": ws.load_metadata().to_dict(),
                        "signing_key_id": kp.key_id,
                    }
                )
                return 0
            if args.case_cmd == "info":
                ws = CaseWorkspace(args.case_dir)
                _print_json(
                    {
                        "case": ws.load_metadata(read_only=True).to_dict(),
                        "evidence_items": [e.to_dict() for e in ws.list_evidence(read_only=True)],
                    }
                )
                return 0
            if args.case_cmd == "migrate":
                ws = CaseWorkspace(args.case_dir)
                report = ws.migrate_to_v3(
                    trusted_pubkey=args.trusted_pubkey,
                    verify_files=args.verify_files,
                    quarantine_anomalies=args.quarantine_anomalies,
                    allow_unauthenticated_custody=args.allow_unauthenticated_custody,
                )
                _print_json(report.to_dict())
                return 0 if not report.anomalies else 6
            if args.case_cmd == "recover":
                ws = CaseWorkspace(args.case_dir)
                actor = args.actor or ws.load_metadata().examiner
                kp = ws.load_signing_keypair()
                try:
                    if args.trusted_pubkey is not None:
                        with tempfile.TemporaryDirectory(prefix="vestara_trust_") as tdir:
                            tstore = TrustedKeyStore(tdir)
                            tstore.add_key(args.trusted_pubkey, label="cli-trusted-pubkey")
                            rec_report = recover_interrupted_acquisitions(
                                ws.root_dir,
                                actor=actor,
                                keypair=kp,
                                trusted_key_store=tstore,
                                verify_segment_digests=args.verify_segment_digests,
                                raise_on_inconsistent=args.fail_on_inconsistent,
                            )
                    else:
                        tstore = TrustedKeyStore(ws.private_key_store_dir)
                        rec_report = recover_interrupted_acquisitions(
                            ws.root_dir,
                            actor=actor,
                            keypair=kp,
                            trusted_key_store=tstore,
                            verify_segment_digests=args.verify_segment_digests,
                            raise_on_inconsistent=args.fail_on_inconsistent,
                        )
                except InconsistentRecoveryStateError as exc:
                    print(f"INDETERMINATE RECOVERY ERROR: {exc}", file=sys.stderr)
                    return 7
                _print_json(_recovery_report_to_dict(rec_report))
                has_indeterminate = any(
                    item.action == RecoveryAction.PRESERVED_INDETERMINATE
                    for item in rec_report.items
                )
                return 7 if has_indeterminate else 0

        if args.command == "evidence":
            if args.ev_cmd == "check-protection":
                status = check_device_protection(
                    args.device, sysfs_root=Path(args.sysfs_root)
                )
                _print_json(status.to_dict())
                return 0 if status.is_fully_protected else 2
            if args.ev_cmd == "protect":
                status = designate_device_protected(
                    args.device, sysfs_root=Path(args.sysfs_root)
                )
                _print_json(status.to_dict())
                return 0
            if args.ev_cmd == "acquire":
                e01_only_flags_set = [
                    flag
                    for flag, active in (
                        ("--compression", args.compression is not None),
                        ("--empty-block-compression", bool(args.empty_block_compression)),
                        ("--max-segment-bytes", args.max_segment_bytes is not None),
                        ("--error-policy", args.error_policy is not None),
                        ("--max-error-ranges", args.max_error_ranges is not None),
                        ("--verify-scratch-dir", args.verify_scratch_dir is not None),
                        ("--shim-path", args.shim_path is not None),
                        ("--launcher-path", args.launcher_path is not None),
                        ("--expected-shim-sha256", args.expected_shim_sha256 is not None),
                        ("--expected-launcher-sha256", args.expected_launcher_sha256 is not None),
                        ("--allow-degraded-no-diskseq", bool(args.allow_degraded_no_diskseq)),
                        ("--allow-volatile-destination", bool(args.allow_volatile_destination)),
                        ("--allow-standard-ro-fallback", bool(args.allow_standard_ro_fallback)),
                        (
                            "--confirm-degraded-source-protection",
                            bool(args.confirm_degraded_source_protection),
                        ),
                        ("--notes", args.notes is not None),
                    )
                    if active
                ]
                if args.format == "raw":
                    if e01_only_flags_set:
                        print(
                            "ARGUMENT ERROR: E01-only flags cannot be used with --format raw: "
                            + ", ".join(e01_only_flags_set),
                            file=sys.stderr,
                        )
                        return 2
                    ws = CaseWorkspace(args.case_dir)
                    actor = args.actor or ws.load_metadata().examiner
                    try:
                        rec = acquire_into_case(
                            workspace=ws,
                            source_path=args.source,
                            evidence_id=args.evidence_id,
                            label=args.label,
                            actor=actor,
                            require_block_protection=args.require_block_protection,
                            sysfs_root=Path(args.sysfs_root),
                        )
                    except (UnsafeEvidencePathError, RawAcquisitionInputError) as exc:
                        print(f"ARGUMENT ERROR: {exc}", file=sys.stderr)
                        return 2
                    except CaseLockError as exc:
                        print(f"CASE LOCKED: {exc}", file=sys.stderr)
                        return 1
                    _print_json(rec.to_dict())
                    return 0

                # --format e01
                if args.allow_standard_ro_fallback and not args.confirm_degraded_source_protection:
                    print(
                        "POLICY ERROR: --allow-standard-ro-fallback reduces source write protection "
                        "to non-latched standard block read-only (DEGRADED_STANDARD_RO_FALLBACK) "
                        "and requires explicit --confirm-degraded-source-protection.",
                        file=sys.stderr,
                    )
                    return 2
                if args.confirm_degraded_source_protection and not args.allow_standard_ro_fallback:
                    print(
                        "ARGUMENT ERROR: --confirm-degraded-source-protection requires "
                        "--allow-standard-ro-fallback.",
                        file=sys.stderr,
                    )
                    return 2

                ws = CaseWorkspace(args.case_dir)
                actor = args.actor or ws.load_metadata().examiner
                try:
                    cfg = E01AcquisitionConfig(
                        evidence_id=args.evidence_id,
                        label=args.label,
                        actor=actor,
                        compression_level=args.compression or "fast",
                        empty_block_compression=bool(args.empty_block_compression),
                        max_segment_bytes=(
                            args.max_segment_bytes
                            if args.max_segment_bytes is not None
                            else DEFAULT_SEGMENT_BYTES
                        ),
                        error_policy=args.error_policy or "abort",
                        max_error_ranges=(
                            args.max_error_ranges
                            if args.max_error_ranges is not None
                            else DEFAULT_MAX_ERROR_RANGES
                        ),
                        require_block_protection=bool(args.require_block_protection),
                        sysfs_root=Path(args.sysfs_root),
                        verify_scratch_dir=(
                            Path(args.verify_scratch_dir)
                            if args.verify_scratch_dir is not None
                            else None
                        ),
                        shim_path=args.shim_path or DEFAULT_SYSTEM_SHIM_PATH,
                        launcher_path=args.launcher_path or DEFAULT_SYSTEM_LAUNCHER_PATH,
                        expected_shim_sha256=args.expected_shim_sha256,
                        expected_launcher_sha256=args.expected_launcher_sha256,
                        allow_degraded_no_diskseq=bool(args.allow_degraded_no_diskseq),
                        allow_volatile_destination=bool(args.allow_volatile_destination),
                        allow_standard_ro_fallback=bool(args.allow_standard_ro_fallback),
                        notes=args.notes or "",
                    )
                except ValueError as exc:
                    print(f"ARGUMENT ERROR: {exc}", file=sys.stderr)
                    return 2

                try:
                    res = acquire_e01_into_case(ws, args.source, cfg)
                except IndeterminateAcquisitionCommitError as exc:
                    _print_json(_commit_result_to_dict(exc.commit_result))
                    print(f"INDETERMINATE COMMIT: {exc}", file=sys.stderr)
                    return 7
                except AcquisitionNotCommittedError as exc:
                    _print_json(_commit_result_to_dict(exc.commit_result))
                    print(f"ACQUISITION NOT COMMITTED: {exc}", file=sys.stderr)
                    return 1
                except ValueError as exc:
                    print(f"ARGUMENT ERROR: {exc}", file=sys.stderr)
                    return 2

                _print_json(res.to_dict())
                return 0
            if args.ev_cmd == "verify":
                ws = CaseWorkspace(args.case_dir)
                actor = args.actor or ws.load_metadata(read_only=args.read_only).examiner
                try:
                    report = verify_evidence_image(
                        workspace=ws,
                        evidence_id=args.evidence_id,
                        actor=actor,
                        image_path_override=args.image,
                        trusted_pubkey=args.trusted_pubkey,
                        launcher_path=args.launcher_path,
                        shim_path=args.shim_path,
                        expected_launcher_sha256=args.expected_launcher_sha256,
                        expected_shim_sha256=args.expected_shim_sha256,
                        verify_scratch_dir=args.verify_scratch_dir,
                        read_only=args.read_only,
                        allow_untrusted_key=args.allow_untrusted_key,
                    )
                except (UnsafeEvidencePathError, RawAcquisitionInputError) as exc:
                    print(f"ARGUMENT ERROR: {exc}", file=sys.stderr)
                    return 2
                except CaseLockError as exc:
                    print(f"CASE LOCKED: {exc}", file=sys.stderr)
                    return 1
                _print_json(report.to_dict())
                if isinstance(report, E01VerificationReport):
                    return report.exit_code
                if report.verification_status == "CUSTODY_TRUST_FAILURE":
                    return 4
                return 0 if report.passed else 3

        if args.command == "custody":
            if args.cust_cmd == "verify":
                ws = CaseWorkspace(args.case_dir)
                with ws.connect_readonly() as conn:
                    res = CustodyChain(conn).verify_chain(trusted_pubkey=args.trusted_pubkey)
                _print_json(res.to_dict())
                if res.valid and (res.trusted_signer or args.allow_untrusted_key):
                    return 0
                return 4

        if args.command == "manifest":
            if args.man_cmd == "export":
                ws = CaseWorkspace(args.case_dir)
                envelope = export_signed_manifest(ws, args.output)
                _print_json(
                    {
                        "status": "exported",
                        "output": str(Path(args.output).resolve()),
                        "manifest_sha256": envelope["integrity"]["manifest_sha256"],
                    }
                )
                return 0
            if args.man_cmd == "verify":
                res = verify_signed_manifest(
                    args.manifest_path, trusted_pubkey=args.trusted_pubkey
                )
                _print_json(res.to_dict())
                if res.valid and (res.trusted_signer or args.allow_untrusted_key):
                    return 0
                return 5

        if args.command == "trust":
            store = TrustedKeyStore()
            if args.tr_cmd == "add":
                entry = store.add_key(args.pubkey, label=args.label)
                _print_json(entry)
                return 0
            if args.tr_cmd == "list":
                _print_json({"keys": store.list_keys()})
                return 0
            if args.tr_cmd == "revoke":
                entry = store.revoke_key(args.key_id)
                _print_json(entry)
                return 0

        if args.command == "playbook":
            ws = CaseWorkspace(args.case_dir)
            actor = args.actor or ws.load_metadata().examiner
            pb = load_playbook(args.playbook)
            runner = PlaybookRunner(ws)
            if args.pb_cmd == "run-offline":
                collected = runner.run_offline_playbook(pb, args.mounted_root, actor=actor)
                _print_json(
                    {
                        "playbook_id": pb.playbook_id,
                        "acquisition_mode": pb.acquisition_mode,
                        "artifacts_collected": [c.to_dict() for c in collected],
                    }
                )
                return 0
            if args.pb_cmd == "run-live":
                target_str = f"{args.user}@{args.host}" if "@" not in args.host else args.host
                collector = LiveSshCollector(
                    ssh_target=target_str,
                    ssh_port=args.port,
                    identity_file=args.identity_file,
                )
                collected = runner.run_live_ssh_playbook(pb, collector, actor=actor)
                _print_json(
                    {
                        "playbook_id": pb.playbook_id,
                        "acquisition_mode": pb.acquisition_mode,
                        "artifacts_collected": [c.to_dict() for c in collected],
                    }
                )
                return 0

        if args.command == "correlate":
            ws = CaseWorkspace(args.case_dir)
            actor = args.actor or ws.load_metadata().examiner
            events, findings = CorrelationEngine(ws).run(actor=actor)
            _print_json(
                {
                    "timeline_events_count": len(events),
                    "findings_count": len(findings),
                    "findings": [f.to_dict() for f in findings],
                }
            )
            return 0

        if args.command == "report":
            ws = CaseWorkspace(args.case_dir)
            actor = args.actor or ws.load_metadata().examiner
            paths = export_case_report_package(ws, args.output_dir, actor=actor)
            _print_json(
                {
                    "status": "report_exported",
                    "files": {k: str(v) for k, v in paths.items()},
                }
            )
            return 0

        if args.command in ("dashboard", "workstation"):
            srv = create_workstation_server(
                case_dir=args.case_dir,
                cases_root=args.cases_root,
                host="127.0.0.1",
                port=args.port,
                read_only=bool(args.read_only),
            )
            bound_port = srv.server_address[1]
            base_url = f"http://127.0.0.1:{bound_port}/"
            mode_note = " [READ-ONLY PEER MODE]" if args.read_only else ""
            print(f"VESTARA Forensic Workstation listening on {base_url}{mode_note}", flush=True)
            if not getattr(args, "no_print_token", False):
                print(
                    f"Session authentication token (enter in login prompt or Authorization: Bearer): "
                    f"{srv.vestara_state.auth_token}",
                    flush=True,
                )
            else:
                print(
                    "Session authentication token suppressed from stdout (--no-print-token); "
                    "read from the 0600 token file below or run vestara-workstation-token.",
                    flush=True,
                )
            if srv.vestara_state.auth_token_file is not None:
                print(f"Session token file (0600): {srv.vestara_state.auth_token_file}", flush=True)
            if args.open_browser:
                import webbrowser

                webbrowser.open(base_url)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
            return 0

        if args.command == "doctor":
            diag = run_system_diagnostics(
                sysfs_root=Path(args.sysfs_root),
                proc_root=Path(args.proc_root),
            )
            _print_json(diag.to_dict())
            return 0

    except EvidenceProtectionError as exc:
        print(f"PROTECTION ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
