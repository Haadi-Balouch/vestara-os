# SPDX-License-Identifier: GPL-3.0-or-later
"""Artifact normalisation, UTC timeline synthesis, and MITRE ATT&CK correlation engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from vestara.case.db import CaseWorkspace
from vestara.common.hashing import canonical_json_bytes, hash_file, sha256_hex
from vestara.common.time import parse_utc_iso, utc_now_iso
from vestara.evidence.custody import CustodyChain

_SYSLOG_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_ISO_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(?P<rest>.*)$"
)
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$"
)
_SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_OK_RE = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"sudo:\s*(?P<user>\S+)\s*:\s*TTY=(?P<tty>[^;]+?)\s*;\s*PWD=(?P<pwd>[^;]+?)\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)

_SUSPICIOUS_CMD_TOKENS = (
    "/dev/tcp/",
    "nc -e",
    "ncat ",
    "bash -i",
    "curl ",
    "wget ",
    "/tmp/",
    "/var/tmp/",
    "base64",
    "authorized_keys",
    "/etc/crontab",
    "/etc/cron",
    "/etc/passwd",
    "/etc/shadow",
    "chmod +s",
    "chmod 4755",
    "useradd",
    "usermod",
)


@dataclass(frozen=True)
class TimelineEvent:
    event_id: str
    timestamp: str
    source_artifact_id: str
    acquisition_mode: str
    event_type: str
    actor: str
    subject: str
    summary: str
    attributes: dict[str, Any]
    artifact_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "source_artifact_id": self.source_artifact_id,
            "acquisition_mode": self.acquisition_mode,
            "event_type": self.event_type,
            "actor": self.actor,
            "subject": self.subject,
            "summary": self.summary,
            "attributes": self.attributes,
            "artifact_sha256": self.artifact_sha256,
        }


@dataclass(frozen=True)
class CorrelationFinding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    acquisition_modes: list[str]
    first_seen: str
    last_seen: str
    rationale: str
    event_ids: list[str]
    artifact_ids: list[str]
    provenance: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "acquisition_modes": self.acquisition_modes,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "rationale": self.rationale,
            "event_ids": self.event_ids,
            "artifact_ids": self.artifact_ids,
            "provenance": self.provenance,
        }


def _normalise_log_timestamp(line: str, fallback_iso: str) -> tuple[str, str]:
    m_iso = _ISO_PREFIX_RE.match(line)
    if m_iso:
        dt = parse_utc_iso(m_iso.group("ts"))
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), m_iso.group("rest")

    m_sys = _SYSLOG_PREFIX_RE.match(line)
    if m_sys:
        year = parse_utc_iso(fallback_iso).year
        mon = _SYSLOG_MONTHS.get(m_sys.group("mon"), 1)
        day = int(m_sys.group("day"))
        hh, mm, ss = (int(x) for x in m_sys.group("hms").split(":"))
        dt = datetime(year, mon, day, hh, mm, ss, tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), m_sys.group("rest")

    return fallback_iso, line


def _make_event_id(artifact_id: str, index: int, event_type: str, summary: str) -> str:
    digest = sha256_hex(f"{artifact_id}:{index}:{event_type}:{summary}".encode("utf-8"))[:12]
    return f"EVT-{digest}"


def _contains_suspicious_token(text: str) -> list[str]:
    lower = text.lower()
    return [tok.strip() for tok in _SUSPICIOUS_CMD_TOKENS if tok.lower() in lower]


class CorrelationEngine:
    """Parses collected artefacts into a UTC timeline and executes MITRE ATT&CK rules."""

    def __init__(self, workspace: CaseWorkspace) -> None:
        self.workspace = workspace

    def run(self, actor: str = "vestara-correlator") -> tuple[list[TimelineEvent], list[CorrelationFinding]]:
        events: list[TimelineEvent] = []
        with self.workspace.connect() as conn:
            art_rows = conn.execute(
                "SELECT * FROM artifacts ORDER BY collected_at ASC, artifact_id ASC"
            ).fetchall()

        for row in art_rows:
            stored_path = Path(row["stored_path"])
            if not stored_path.exists():
                raise FileNotFoundError(
                    f"Collected artifact file missing on disk: {stored_path} ({row['artifact_id']})"
                )
            actual_sha = hash_file(stored_path).sha256
            if actual_sha != row["sha256"]:
                raise ValueError(
                    f"Artifact integrity mismatch for {row['artifact_id']}: "
                    f"expected {row['sha256']}, got {actual_sha}"
                )
            text = stored_path.read_text(encoding="utf-8", errors="replace")
            events.extend(self._parse_artifact(dict(row), text))

        events.sort(key=lambda e: (e.timestamp, e.event_id))
        findings = self._evaluate_rules(events)

        kp = self.workspace.load_signing_keypair()
        with self.workspace.connect() as conn:
            conn.execute("DELETE FROM timeline_events")
            conn.execute("DELETE FROM correlation_findings")

            for ev in events:
                conn.execute(
                    """
                    INSERT INTO timeline_events (
                        event_id, timestamp, source_artifact_id, acquisition_mode,
                        event_type, actor, subject, summary, attributes_json, artifact_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev.event_id,
                        ev.timestamp,
                        ev.source_artifact_id,
                        ev.acquisition_mode,
                        ev.event_type,
                        ev.actor,
                        ev.subject,
                        ev.summary,
                        canonical_json_bytes(ev.attributes).decode("utf-8"),
                        ev.artifact_sha256,
                    ),
                )

            for fn in findings:
                conn.execute(
                    """
                    INSERT INTO correlation_findings (
                        finding_id, rule_id, title, severity, mitre_tactic, mitre_technique,
                        acquisition_modes, first_seen, last_seen, rationale,
                        event_ids_json, artifact_ids_json, provenance_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fn.finding_id,
                        fn.rule_id,
                        fn.title,
                        fn.severity,
                        fn.mitre_tactic,
                        fn.mitre_technique,
                        ",".join(fn.acquisition_modes),
                        fn.first_seen,
                        fn.last_seen,
                        fn.rationale,
                        canonical_json_bytes(fn.event_ids).decode("utf-8"),
                        canonical_json_bytes(fn.artifact_ids).decode("utf-8"),
                        canonical_json_bytes(fn.provenance).decode("utf-8"),
                    ),
                )

            chain = CustodyChain(conn)
            chain.append_entry(
                actor=actor,
                action="CORRELATION_COMPLETED",
                evidence_id=None,
                details={
                    "timeline_events_count": len(events),
                    "findings_count": len(findings),
                    "finding_ids": [f.finding_id for f in findings],
                },
                timestamp=utc_now_iso(),
            )
            chain.create_checkpoint(kp)

        return events, findings

    def load_timeline(self) -> list[TimelineEvent]:
        with self.workspace.connect_readonly() as conn:
            rows = conn.execute(
                "SELECT * FROM timeline_events ORDER BY timestamp ASC, event_id ASC"
            ).fetchall()
        return [
            TimelineEvent(
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                source_artifact_id=r["source_artifact_id"],
                acquisition_mode=r["acquisition_mode"],
                event_type=r["event_type"],
                actor=r["actor"],
                subject=r["subject"],
                summary=r["summary"],
                attributes=json.loads(r["attributes_json"]),
                artifact_sha256=r["artifact_sha256"],
            )
            for r in rows
        ]

    def load_findings(self) -> list[CorrelationFinding]:
        with self.workspace.connect_readonly() as conn:
            rows = conn.execute(
                "SELECT * FROM correlation_findings ORDER BY first_seen ASC, finding_id ASC"
            ).fetchall()
        return [
            CorrelationFinding(
                finding_id=r["finding_id"],
                rule_id=r["rule_id"],
                title=r["title"],
                severity=r["severity"],
                mitre_tactic=r["mitre_tactic"],
                mitre_technique=r["mitre_technique"],
                acquisition_modes=[m for m in r["acquisition_modes"].split(",") if m],
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                rationale=r["rationale"],
                event_ids=json.loads(r["event_ids_json"]),
                artifact_ids=json.loads(r["artifact_ids_json"]),
                provenance=json.loads(r["provenance_json"]),
            )
            for r in rows
        ]

    def _parse_artifact(self, row: dict[str, Any], text: str) -> list[TimelineEvent]:
        step_id = row["step_id"]
        artifact_id = row["artifact_id"]
        mode = row["acquisition_mode"]
        sha = row["sha256"]
        collected_at = row["collected_at"]
        out: list[TimelineEvent] = []
        idx = 0

        current_section = step_id
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("==> ") and line.endswith(" <=="):
                current_section = line[4:-4].strip()
                continue

            idx += 1
            if "auth" in step_id:
                ts, body = _normalise_log_timestamp(line, collected_at)
                m_fail = _SSH_FAIL_RE.search(body)
                if m_fail:
                    user = m_fail.group("user")
                    ip = m_fail.group("ip")
                    port = m_fail.group("port")
                    summary = f"Failed SSH password login for user '{user}' from {ip}:{port}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "SSH_AUTH_FAILURE", summary),
                            timestamp=ts,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="SSH_AUTH_FAILURE",
                            actor=ip,
                            subject=user,
                            summary=summary,
                            attributes={"source_ip": ip, "port": int(port), "user": user, "raw": line},
                            artifact_sha256=sha,
                        )
                    )
                    continue

                m_ok = _SSH_OK_RE.search(body)
                if m_ok:
                    user = m_ok.group("user")
                    ip = m_ok.group("ip")
                    port = m_ok.group("port")
                    method = m_ok.group("method")
                    summary = f"Accepted SSH {method} login for user '{user}' from {ip}:{port}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "SSH_AUTH_SUCCESS", summary),
                            timestamp=ts,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="SSH_AUTH_SUCCESS",
                            actor=ip,
                            subject=user,
                            summary=summary,
                            attributes={
                                "source_ip": ip,
                                "port": int(port),
                                "user": user,
                                "method": method,
                                "raw": line,
                            },
                            artifact_sha256=sha,
                        )
                    )
                    continue

                m_sudo = _SUDO_RE.search(body)
                if m_sudo:
                    user = m_sudo.group("user")
                    target = m_sudo.group("target")
                    cmd = m_sudo.group("cmd").strip()
                    indicators = _contains_suspicious_token(cmd)
                    summary = f"sudo execution by '{user}' as '{target}': {cmd}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "SUDO_COMMAND", summary),
                            timestamp=ts,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="SUDO_COMMAND",
                            actor=user,
                            subject=cmd,
                            summary=summary,
                            attributes={
                                "user": user,
                                "target_user": target,
                                "command": cmd,
                                "indicators": indicators,
                                "raw": line,
                            },
                            artifact_sha256=sha,
                        )
                    )
                    continue

            elif "passwd" in step_id:
                if line.startswith("#") or line.count(":") < 6:
                    continue
                parts = line.split(":")
                username, _, uid_s, gid_s, gecos, home, shell = parts[:7]
                try:
                    uid = int(uid_s)
                    gid = int(gid_s)
                except ValueError:
                    continue
                if uid == 0 and username != "root":
                    summary = f"Unauthorized UID 0 account '{username}' (home={home}, shell={shell}) in /etc/passwd"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "UID0_BACKDOOR_ACCOUNT", summary),
                            timestamp=collected_at,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="UID0_BACKDOOR_ACCOUNT",
                            actor="system",
                            subject=username,
                            summary=summary,
                            attributes={
                                "username": username,
                                "uid": uid,
                                "gid": gid,
                                "gecos": gecos,
                                "home": home,
                                "shell": shell,
                            },
                            artifact_sha256=sha,
                        )
                    )

            elif "cron" in step_id:
                if line.startswith("#") or "=" in line.split()[0]:
                    continue
                indicators = _contains_suspicious_token(line)
                if indicators or line.startswith("*") or line.startswith("@"):
                    summary = f"Cron job in {current_section}: {line}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "CRON_JOB_ENTRY", summary),
                            timestamp=collected_at,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="CRON_JOB_ENTRY",
                            actor=current_section,
                            subject=line,
                            summary=summary,
                            attributes={
                                "source_file": current_section,
                                "entry": line,
                                "indicators": indicators,
                            },
                            artifact_sha256=sha,
                        )
                    )

            elif "ssh-keys" in step_id or "ssh_keys" in step_id or "authorized_keys" in step_id:
                if line.startswith("#"):
                    continue
                if "ssh-" in line or "ecdsa-" in line:
                    summary = f"SSH authorized_keys entry in {current_section}: {line[:96]}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "SSH_AUTHORIZED_KEY", summary),
                            timestamp=collected_at,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="SSH_AUTHORIZED_KEY",
                            actor=current_section,
                            subject=line,
                            summary=summary,
                            attributes={
                                "key_file": current_section,
                                "key_line": line,
                                "has_forced_command": "command=" in line,
                            },
                            artifact_sha256=sha,
                        )
                    )

            elif "history" in step_id or "histories" in step_id:
                if line.startswith("#"):
                    continue
                indicators = _contains_suspicious_token(line)
                if indicators:
                    summary = f"Suspicious shell history command in {current_section}: {line}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "SHELL_HISTORY_CMD", summary),
                            timestamp=collected_at,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="SHELL_HISTORY_CMD",
                            actor=current_section,
                            subject=line,
                            summary=summary,
                            attributes={
                                "history_file": current_section,
                                "command": line,
                                "indicators": indicators,
                            },
                            artifact_sha256=sha,
                        )
                    )

            elif "process" in step_id:
                indicators = _contains_suspicious_token(line)
                if indicators:
                    summary = f"Suspicious live process detected: {line}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "LIVE_PROCESS", summary),
                            timestamp=collected_at,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="LIVE_PROCESS",
                            actor="live-process-table",
                            subject=line,
                            summary=summary,
                            attributes={"process_line": line, "indicators": indicators},
                            artifact_sha256=sha,
                        )
                    )

            elif "socket" in step_id or "network" in step_id:
                if any(p in line for p in ("4444", "1337", "9001", "nc", "bash", "python")):
                    summary = f"Suspicious live network socket: {line}"
                    out.append(
                        TimelineEvent(
                            event_id=_make_event_id(artifact_id, idx, "LIVE_SOCKET", summary),
                            timestamp=collected_at,
                            source_artifact_id=artifact_id,
                            acquisition_mode=mode,
                            event_type="LIVE_SOCKET",
                            actor="live-socket-table",
                            subject=line,
                            summary=summary,
                            attributes={"socket_line": line},
                            artifact_sha256=sha,
                        )
                    )

        return out

    def _evaluate_rules(self, events: list[TimelineEvent]) -> list[CorrelationFinding]:
        findings: list[CorrelationFinding] = []

        def make_finding(
            rule_id: str,
            title: str,
            severity: str,
            tactic: str,
            technique: str,
            rationale: str,
            matched: list[TimelineEvent],
        ) -> CorrelationFinding:
            modes = sorted({e.acquisition_mode for e in matched})
            art_ids = sorted({e.source_artifact_id for e in matched})
            ev_ids = [e.event_id for e in matched]
            first_ts = min(e.timestamp for e in matched)
            last_ts = max(e.timestamp for e in matched)
            prov_map: dict[str, dict[str, str]] = {}
            for e in matched:
                prov_map[e.source_artifact_id] = {
                    "artifact_id": e.source_artifact_id,
                    "acquisition_mode": e.acquisition_mode,
                    "artifact_sha256": e.artifact_sha256,
                }
            fid_hash = sha256_hex(f"{rule_id}:{','.join(ev_ids)}".encode("utf-8"))[:10]
            return CorrelationFinding(
                finding_id=f"FND-{rule_id}-{fid_hash}",
                rule_id=rule_id,
                title=title,
                severity=severity,
                mitre_tactic=tactic,
                mitre_technique=technique,
                acquisition_modes=modes,
                first_seen=first_ts,
                last_seen=last_ts,
                rationale=rationale,
                event_ids=ev_ids,
                artifact_ids=art_ids,
                provenance=list(prov_map.values()),
            )

        # Rule 1: SSH Brute-Force -> Successful Login
        failures_by_ip: dict[str, list[TimelineEvent]] = {}
        for ev in events:
            if ev.event_type == "SSH_AUTH_FAILURE":
                failures_by_ip.setdefault(ev.actor, []).append(ev)
            elif ev.event_type == "SSH_AUTH_SUCCESS":
                prior_fails = failures_by_ip.get(ev.actor, [])
                if len(prior_fails) >= 3:
                    matched = prior_fails + [ev]
                    findings.append(
                        make_finding(
                            rule_id="VESTARA-RULE-001",
                            title="SSH Brute-Force Followed by Successful Compromise",
                            severity="HIGH",
                            tactic="Initial Access / Credential Access (TA0001 / TA0006)",
                            technique="T1110.001 (Password Guessing) -> T1078 (Valid Accounts)",
                            rationale=(
                                f"Source IP {ev.actor} generated {len(prior_fails)} failed SSH login "
                                f"attempts before successfully authenticating as '{ev.subject}'."
                            ),
                            matched=matched,
                        )
                    )

        # Rule 2: Suspicious Sudo Privilege Escalation
        sudo_events = [
            e
            for e in events
            if e.event_type == "SUDO_COMMAND" and e.attributes.get("indicators")
        ]
        if sudo_events:
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-002",
                    title="Suspicious Sudo Privilege Escalation",
                    severity="HIGH",
                    tactic="Privilege Escalation (TA0004)",
                    technique="T1548.003 (Abuse Elevation Control Mechanism: Sudo)",
                    rationale=(
                        f"Detected {len(sudo_events)} sudo command(s) touching sensitive persistence "
                        f"or privilege paths: {'; '.join(e.subject for e in sudo_events)}"
                    ),
                    matched=sudo_events,
                )
            )

        # Rule 3: UID 0 Backdoor Account
        uid0_events = [e for e in events if e.event_type == "UID0_BACKDOOR_ACCOUNT"]
        if uid0_events:
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-003",
                    title="Unauthorized UID-0 Backdoor Account",
                    severity="CRITICAL",
                    tactic="Persistence / Privilege Escalation (TA0003 / TA0004)",
                    technique="T1136.001 (Create Account: Local Account)",
                    rationale=(
                        "Non-root account(s) configured with UID 0 (root privileges) in /etc/passwd: "
                        + ", ".join(e.subject for e in uid0_events)
                    ),
                    matched=uid0_events,
                )
            )

        # Rule 4: Suspicious Cron Persistence
        cron_events = [
            e
            for e in events
            if e.event_type == "CRON_JOB_ENTRY" and e.attributes.get("indicators")
        ]
        if cron_events:
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-004",
                    title="Suspicious Cron Scheduled Task Persistence",
                    severity="CRITICAL",
                    tactic="Persistence / Execution (TA0003 / TA0002)",
                    technique="T1053.003 (Scheduled Task/Job: Cron)",
                    rationale=(
                        f"Detected {len(cron_events)} cron persistence entry/entries with suspicious "
                        f"indicators: {'; '.join(e.subject for e in cron_events)}"
                    ),
                    matched=cron_events,
                )
            )

        # Rule 5: SSH Authorized Keys Persistence
        ssh_key_events = [e for e in events if e.event_type == "SSH_AUTHORIZED_KEY"]
        if ssh_key_events:
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-005",
                    title="SSH Authorized Keys Persistence Entry",
                    severity="HIGH",
                    tactic="Persistence (TA0003)",
                    technique="T1098.004 (Account Manipulation: SSH Authorized Keys)",
                    rationale=(
                        f"Detected {len(ssh_key_events)} SSH public key entry/entries in "
                        f"{', '.join(sorted({e.actor for e in ssh_key_events}))}."
                    ),
                    matched=ssh_key_events,
                )
            )

        # Rule 6: Suspicious Shell History
        hist_events = [e for e in events if e.event_type == "SHELL_HISTORY_CMD"]
        if hist_events:
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-006",
                    title="Post-Exploitation Commands in Shell History",
                    severity="HIGH",
                    tactic="Execution / Defense Evasion (TA0002 / TA0005)",
                    technique="T1059.004 (Command and Scripting Interpreter: Unix Shell)",
                    rationale=(
                        f"Detected {len(hist_events)} post-exploitation command(s) in user shell history."
                    ),
                    matched=hist_events,
                )
            )

        # Rule 7: Live Process / Socket Backdoor
        live_events = [e for e in events if e.event_type in ("LIVE_PROCESS", "LIVE_SOCKET")]
        if live_events:
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-007",
                    title="Volatile Live Process or Network Backdoor Activity",
                    severity="CRITICAL",
                    tactic="Command and Control / Execution (TA0011 / TA0002)",
                    technique="T1071 (Application Layer Protocol) / T1059.004 (Unix Shell)",
                    rationale=(
                        f"Live-host SSH triage captured {len(live_events)} active suspicious "
                        f"process/socket indicator(s)."
                    ),
                    matched=live_events,
                )
            )

        # Rule 8: Multi-Stage Linux Intrusion Chain
        if len(findings) >= 2:
            all_chain_events: list[TimelineEvent] = []
            seen_ids: set[str] = set()
            for f in findings:
                for ev in events:
                    if ev.event_id in f.event_ids and ev.event_id not in seen_ids:
                        seen_ids.add(ev.event_id)
                        all_chain_events.append(ev)
            chain_rules = [f.rule_id for f in findings]
            findings.append(
                make_finding(
                    rule_id="VESTARA-RULE-008",
                    title="Multi-Stage Linux Intrusion Chain (Access -> Escalation -> Persistence)",
                    severity="CRITICAL",
                    tactic="Multi-Stage Kill Chain (TA0001 -> TA0004 -> TA0003)",
                    technique="T1110 -> T1548.003 -> T1053.003 / T1098.004 / T1136.001",
                    rationale=(
                        f"Correlated {len(findings)} distinct attack stages ({', '.join(chain_rules)}) "
                        f"across {len({e.source_artifact_id for e in all_chain_events})} verified forensic "
                        f"artefacts."
                    ),
                    matched=all_chain_events,
                )
            )

        return findings
