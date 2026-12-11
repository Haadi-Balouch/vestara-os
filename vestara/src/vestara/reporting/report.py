# SPDX-License-Identifier: GPL-3.0-or-later
"""HTML report generation and signed forensic case export bundle for VESTARA."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from vestara.case.db import CaseWorkspace
from vestara.common.hashing import canonical_json_bytes
from vestara.common.time import utc_now_iso
from vestara.correlation.engine import CorrelationEngine
from vestara.evidence.custody import CustodyChain
from vestara.evidence.manifest import export_signed_manifest


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def build_case_summary_dict(workspace: CaseWorkspace) -> dict[str, Any]:
    """Assemble the complete case state into a canonical dictionary strictly read-only."""
    meta = workspace.load_metadata(read_only=True)
    evidence = [e.to_dict() for e in workspace.list_evidence(read_only=True)]
    engine = CorrelationEngine(workspace)
    timeline = [t.to_dict() for t in engine.load_timeline()]
    findings = [f.to_dict() for f in engine.load_findings()]

    with workspace.connect_readonly() as conn:
        art_rows = conn.execute(
            "SELECT * FROM artifacts ORDER BY collected_at ASC, artifact_id ASC"
        ).fetchall()
        artifacts = [dict(r) for r in art_rows]
        chain = CustodyChain(conn)
        custody_verification = chain.verify_chain().to_dict()
        custody_entries = [e.to_dict() for e in chain.list_entries()]
        checkpoints = [c.to_dict() for c in chain.list_checkpoints()]

    return {
        "schema": "vestara.case-report.v1",
        "generated_at": utc_now_iso(),
        "case": meta.to_dict(),
        "evidence": evidence,
        "artifacts": artifacts,
        "findings": findings,
        "timeline": timeline,
        "custody": {
            "verification": custody_verification,
            "entries": custody_entries,
            "checkpoints": checkpoints,
        },
    }


def render_html_report(summary: dict[str, Any]) -> str:
    """Render a self-contained, offline-viewable HTML forensic report."""
    case = summary["case"]
    evidence = summary["evidence"]
    artifacts = summary["artifacts"]
    findings = summary["findings"]
    timeline = summary["timeline"]
    custody = summary["custody"]
    ver = custody["verification"]

    findings_html = []
    for f in findings:
        sev = f["severity"].upper()
        badge_cls = "crit" if sev == "CRITICAL" else "high"
        modes = ", ".join(f["acquisition_modes"])
        prov_rows = "".join(
            f"<li><code>{_esc(p['artifact_id'])}</code> [{_esc(p['acquisition_mode'])}] "
            f"SHA-256: <code>{_esc(p['artifact_sha256'])}</code></li>"
            for p in f["provenance"]
        )
        findings_html.append(
            f"""
            <div class="card finding">
              <div class="finding-header">
                <span class="badge {badge_cls}">{_esc(sev)}</span>
                <strong>{_esc(f['rule_id'])}: {_esc(f['title'])}</strong>
                <span class="meta-tag">Mode: {_esc(modes)}</span>
              </div>
              <p class="mitre"><strong>MITRE ATT&amp;CK:</strong> {_esc(f['mitre_tactic'])} &mdash; <code>{_esc(f['mitre_technique'])}</code></p>
              <p>{_esc(f['rationale'])}</p>
              <p class="small">Window: <code>{_esc(f['first_seen'])}</code> &rarr; <code>{_esc(f['last_seen'])}</code> | Events: <code>{_esc(', '.join(f['event_ids']))}</code></p>
              <details>
                <summary>Cryptographic Provenance ({len(f['provenance'])} artefact(s))</summary>
                <ul>{prov_rows}</ul>
              </details>
            </div>
            """
        )

    ev_rows = "".join(
        f"""
        <tr>
          <td><code>{_esc(e['evidence_id'])}</code></td>
          <td>{_esc(e['label'])}</td>
          <td><span class="mode-pill">{_esc(e['acquisition_mode'])}</span></td>
          <td><code>{_esc(e['protection_state'])}</code></td>
          <td>{_esc(e['size_bytes'])}</td>
          <td><code>{_esc(e['sha256'][:24])}...</code><br><small>BLAKE2b: <code>{_esc(e['blake2b'][:24])}...</code></small></td>
          <td><strong>{_esc(e['verification_status'])}</strong></td>
        </tr>
        """
        for e in evidence
    ) or '<tr><td colspan="7">No disk images registered.</td></tr>'

    art_rows = "".join(
        f"""
        <tr>
          <td><code>{_esc(a['artifact_id'])}</code></td>
          <td>{_esc(a['playbook_id'])} / <code>{_esc(a['step_id'])}</code></td>
          <td><span class="mode-pill">{_esc(a['acquisition_mode'])}</span></td>
          <td><code>{_esc(a['source_origin'])}</code></td>
          <td>{_esc(a['size_bytes'])} B</td>
          <td><code>{_esc(a['sha256'])}</code></td>
        </tr>
        """
        for a in artifacts
    ) or '<tr><td colspan="6">No playbook artefacts collected.</td></tr>'

    tl_rows = "".join(
        f"""
        <tr>
          <td><code>{_esc(t['timestamp'])}</code></td>
          <td><span class="mode-pill">{_esc(t['acquisition_mode'])}</span></td>
          <td><code>{_esc(t['event_type'])}</code></td>
          <td><code>{_esc(t['actor'])}</code></td>
          <td>{_esc(t['summary'])}</td>
          <td><code>{_esc(t['source_artifact_id'])}</code></td>
        </tr>
        """
        for t in timeline
    ) or '<tr><td colspan="6">No timeline events extracted.</td></tr>'

    cust_rows = "".join(
        f"""
        <tr>
          <td>{_esc(c['seq'])}</td>
          <td><code>{_esc(c['timestamp'])}</code></td>
          <td>{_esc(c['actor'])}</td>
          <td><code>{_esc(c['action'])}</code></td>
          <td><code>{_esc(c['prev_hash'][:16])}...</code></td>
          <td><code>{_esc(c['entry_hash'][:16])}...</code></td>
        </tr>
        """
        for c in custody["entries"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>VESTARA Forensic Report &mdash; {_esc(case['case_id'])}</title>
  <style>
    :root {{
      --bg: #0b0f17;
      --panel: #131b2e;
      --border: #263452;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --crit: #ef4444;
      --high: #f59e0b;
      --ok: #10b981;
    }}
    body {{
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2rem;
      line-height: 1.5;
    }}
    h1, h2, h3 {{ color: #f8fafc; margin-top: 1.8rem; }}
    .header {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-left: 5px solid var(--accent);
      padding: 1.25rem 1.5rem;
      border-radius: 8px;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 1rem;
      margin-top: 1rem;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem 1.25rem;
      margin-bottom: 1rem;
    }}
    .badge {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 4px;
      font-size: 0.78rem;
      font-weight: 700;
      margin-right: 0.5rem;
    }}
    .badge.crit {{ background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid var(--crit); }}
    .badge.high {{ background: rgba(245,158,11,0.2); color: #fcd34d; border: 1px solid var(--high); }}
    . badge.ok {{ background: rgba(16,185,129,0.2); color: #6ee7b7; border: 1px solid var(--ok); }}
    .mode-pill {{
      background: #1e293b;
      border: 1px solid #475569;
      padding: 0.1rem 0.45rem;
      border-radius: 4px;
      font-size: 0.78rem;
      text-transform: uppercase;
    }}
    .meta-tag {{ float: right; color: var(--muted); font-size: 0.85rem; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--border);
      font-size: 0.9rem;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 0.55rem 0.75rem;
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: #1a2540; color: #cbd5e1; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.85em; color: #7dd3fc; }}
    .small {{ font-size: 0.85rem; color: var(--muted); }}
    .limitation {{ border-left: 4px solid var(--high); }}
  </style>
</head>
<body>
  <div class="header">
    <h1>VESTARA OS &mdash; Verifiable DFIR Case Report</h1>
    <p><strong>Case ID:</strong> <code>{_esc(case['case_id'])}</code> |
       <strong>Title:</strong> {_esc(case['title'])} |
       <strong>Examiner:</strong> {_esc(case['examiner'])} |
       <strong>Generated (UTC):</strong> <code>{_esc(summary['generated_at'])}</code></p>
    <p class="small"><strong>Case Ed25519 Key ID:</strong> <code>{_esc(case['key_id'])}</code> |
       <strong>Public Key:</strong> <code>{_esc(case['public_key_hex'])}</code></p>
  </div>

  <div class="grid">
    <div class="card"><strong>Evidence Items:</strong> {len(evidence)}</div>
    <div class="card"><strong>Collected Artefacts:</strong> {len(artifacts)}</div>
    <div class="card"><strong>Timeline Events:</strong> {len(timeline)}</div>
    <div class="card"><strong>Correlated Findings:</strong> {len(findings)}</div>
    <div class="card"><strong>Custody Chain Verified:</strong> <code>{_esc(ver['valid'])}</code> ({_esc(ver['entries_checked'])} entries, {_esc(ver['checkpoints_checked'])} signed checkpoints)</div>
  </div>

  <h2>1. Correlated Findings &amp; MITRE ATT&amp;CK Provenance</h2>
  {"".join(findings_html) if findings_html else '<div class="card">No correlation findings triggered.</div>'}

  <h2>2. Acquired Disk Evidence</h2>
  <table>
    <thead>
      <tr>
        <th>Evidence ID</th><th>Label</th><th>Mode</th><th>Kernel Protection</th>
        <th>Bytes</th><th>Cryptographic Hashes</th><th>Status</th>
      </tr>
    </thead>
    <tbody>{ev_rows}</tbody>
  </table>

  <h2>3. Collected Playbook Artefacts (Offline vs. Live Separation)</h2>
  <table>
    <thead>
      <tr>
        <th>Artifact ID</th><th>Playbook / Step</th><th>Mode</th>
        <th>Source Origin</th><th>Size</th><th>SHA-256</th>
      </tr>
    </thead>
    <tbody>{art_rows}</tbody>
  </table>

  <h2>4. Normalized UTC Timeline</h2>
  <table>
    <thead>
      <tr>
        <th>UTC Timestamp</th><th>Mode</th><th>Event Type</th>
        <th>Actor</th><th>Summary</th><th>Provenance Artifact</th>
      </tr>
    </thead>
    <tbody>{tl_rows}</tbody>
  </table>

  <h2>5. Hash-Linked Chain-of-Custody Journal</h2>
  <table>
    <thead>
      <tr>
        <th>Seq</th><th>UTC Timestamp</th><th>Actor</th>
        <th>Action</th><th>Prev Hash</th><th>Entry Hash</th>
      </tr>
    </thead>
    <tbody>{cust_rows}</tbody>
  </table>

  <h2>6. Technical Scope &amp; Limitations Notice</h2>
  <div class="card limitation">
    <p><strong>Software Write-Protection Scope:</strong> VESTARA's custom Linux 6.12.117-vestara kernel patch enforces irreversible block-layer read-only protection (<code>GD_EVIDENCE_PROTECTED</code>) and rejects destructive block ioctls inside the running kernel. However, kernel-level software write blocking is <strong>not</strong> a substitute for a NIST CFTT-validated physical hardware write blocker against controller firmware or bus-level DMA faults.</p>
    <p><strong>Custody &amp; Signatures:</strong> Hash chains and Ed25519 signatures guarantee mathematical tamper-evidence from the moment of acquisition onward, not legal admissibility by themselves.</p>
  </div>
</body>
</html>
"""


def export_case_report_package(
    workspace: CaseWorkspace,
    output_dir: Path | str,
    actor: str = "vestara-reporter",
) -> dict[str, Path]:
    """Generate `report.html`, `summary.json`, and a signed `manifest.json` in `output_dir`."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    kp = workspace.load_signing_keypair()
    with workspace.connect() as conn:
        chain = CustodyChain(conn)
        chain.append_entry(
            actor=actor,
            action="REPORT_EXPORTED",
            evidence_id=None,
            details={"output_dir": str(out)},
            timestamp=utc_now_iso(),
        )
        chain.create_checkpoint(kp)

    summary = build_case_summary_dict(workspace)
    summary_path = out / "summary.json"
    report_path = out / "report.html"
    manifest_path = out / "manifest.json"

    summary_path.write_bytes(canonical_json_bytes(summary))
    report_path.write_text(render_html_report(summary), encoding="utf-8")
    export_signed_manifest(workspace=workspace, output_path=manifest_path)

    return {
        "summary_json": summary_path,
        "report_html": report_path,
        "manifest_json": manifest_path,
    }
