/* SPDX-License-Identifier: GPL-3.0-or-later */
/* VESTARA OS Forensic Workstation Client Controller — 100% Real Backend Wired */

"use strict";

(function () {
  let CSRF_TOKEN =
    (document.querySelector('meta[name="vestara-csrf"]') || {}).content || "";

  const STATE = {
    view: "dashboard",
    system: null,
    cases: [],
    casesRoot: "",
    playbooks: [],
    jobs: [],
    summary: null,
    pollTimer: null,
    pendingConfirmFn: null,
  };

  const VIEW_META = {
    dashboard: [
      "Forensic Workstation Dashboard",
      "Real-time system posture, evidence integrity, and chain-of-custody overview",
    ],
    acquisition: [
      "Evidence Acquisition & Kernel Write-Protection",
      "Live block-device protection latch and atomic dual-hashed Raw / E01 acquisition",
    ],
    evidence: [
      "Evidence Inventory & Cryptographic Integrity",
      "SHA-256 / BLAKE2b provenance inspection, read-only peer verify, and audited verify",
    ],
    custody: [
      "Chain of Custody, Ed25519 Trust Store & Manifests",
      "Five-state cryptographic verification, trusted public key management, and signed exports",
    ],
    cases: [
      "Case Workspaces & Forensic Operations",
      "Workspace lifecycle, offline playbook triage, correlation engine, and crash recovery",
    ],
    timeline: [
      "Chronological UTC Timeline & MITRE ATT&CK Analysis",
      "Strict epistemic separation between observed artifact facts and analytical conclusions",
    ],
    system: [
      "System Diagnostics & Security Posture",
      "Live vestara doctor checks, native E01 artifact verification, and kernel audit log",
    ],
    reporting: [
      "Forensic Reporting & Signed Package Export",
      "Generate court-grade self-contained HTML reports, JSON summaries, and Ed25519 manifests",
    ],
  };

  // ---- Utilities -----------------------------------------------------------
  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(n) {
    const num = Number(n);
    if (!Number.isFinite(num) || num < 0) return "--";
    if (num < 1024) return `${num} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let v = num / 1024;
    let idx = 0;
    while (v >= 1024 && idx < units.length - 1) {
      v /= 1024;
      idx += 1;
    }
    return `${v.toFixed(2)} ${units[idx]}`;
  }

  function shortHash(h) {
    if (!h) return "--";
    const s = String(h);
    return s.length > 20 ? `${s.slice(0, 16)}...${s.slice(-6)}` : s;
  }

  function toast(message, level = "info") {
    const container = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${level}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 5200);
  }

  function showAuthModal(msg) {
    const modal = $("auth-modal");
    const errBox = $("auth-error-box");
    if (modal) modal.hidden = false;
    if (errBox) {
      if (msg) {
        errBox.hidden = false;
        errBox.textContent = msg;
      } else {
        errBox.hidden = true;
        errBox.textContent = "";
      }
    }
  }

  function hideAuthModal() {
    const modal = $("auth-modal");
    const errBox = $("auth-error-box");
    if (modal) modal.hidden = true;
    if (errBox) {
      errBox.hidden = true;
      errBox.textContent = "";
    }
  }

  async function apiGet(path) {
    const resp = await fetch(path, {
      method: "GET",
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    const data = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
    if (resp.status === 401) {
      CSRF_TOKEN = "";
      showAuthModal(data.error || "Authentication required.");
      throw new Error(data.error || "Authentication required");
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  async function apiPost(path, body) {
    const resp = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Vestara-Token": CSRF_TOKEN,
      },
      body: JSON.stringify(body || {}),
      cache: "no-store",
    });
    const data = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
    if (resp.status === 401 && path !== "/api/auth/login") {
      CSRF_TOKEN = "";
      showAuthModal(data.error || "Authentication required.");
      throw new Error(data.error || "Authentication required");
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function statusBadge(text, level) {
    return `<span class="badge ${level}">${esc(text)}</span>`;
  }

  function custodyBadgeInfo(ver) {
    if (!ver) return { text: "No Case", cls: "neutral" };
    if (ver.status === "VALID_AND_TRUSTED") return { text: "VALID & TRUSTED", cls: "ok" };
    if (ver.status === "VALID_UNTRUSTED_KEY") return { text: "UNTRUSTED SIGNER", cls: "warn" };
    return { text: ver.status || "INVALID", cls: "danger" };
  }

  function evidenceStatusClass(st) {
    const s = String(st || "");
    if (s === "VERIFIED_OK" || s === "VERIFIED_AT_ACQUISITION") return "ok";
    if (s === "VERIFIED_WITH_READ_ERRORS" || s === "VERIFIED_DB_ONLY" || s.includes("PENDING"))
      return "warn";
    return "danger";
  }

  // ---- Navigation ----------------------------------------------------------
  function switchView(viewName) {
    if (!VIEW_META[viewName]) return;
    STATE.view = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".module-view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    const [title, sub] = VIEW_META[viewName];
    $("topbar-title").textContent = title;
    $("topbar-subtitle").textContent = sub;

    if (viewName === "system") {
      loadAuditLog();
    }
  }

  // ---- Bootstrap & Render --------------------------------------------------
  async function loadAll() {
    try {
      const data = await apiGet("/api/bootstrap");
      STATE.system = data.system;
      STATE.cases = data.cases || [];
      STATE.casesRoot = data.cases_root || "";
      STATE.playbooks = data.playbooks || [];
      STATE.jobs = data.jobs || [];
      STATE.summary = data.summary || null;
      renderAll();
      scheduleJobPolling();
    } catch (err) {
      toast(`Failed to load workstation state: ${err.message}`, "danger");
    }
  }

  function scheduleJobPolling() {
    const active = STATE.jobs.some((j) => j.status === "QUEUED" || j.status === "RUNNING");
    if (active && !STATE.pollTimer) {
      STATE.pollTimer = setInterval(async () => {
        try {
          const data = await apiGet("/api/jobs");
          const prevActive = STATE.jobs.some(
            (j) => j.status === "QUEUED" || j.status === "RUNNING"
          );
          STATE.jobs = data.jobs || [];
          renderJobsTable();
          const nowActive = STATE.jobs.some(
            (j) => j.status === "QUEUED" || j.status === "RUNNING"
          );
          if (prevActive && !nowActive) {
            clearInterval(STATE.pollTimer);
            STATE.pollTimer = null;
            await loadAll();
            toast("Background forensic job completed.", "ok");
          }
        } catch (_e) {
          /* ignore transient poll error */
        }
      }, 1500);
    } else if (!active && STATE.pollTimer) {
      clearInterval(STATE.pollTimer);
      STATE.pollTimer = null;
    }
  }

  function renderAll() {
    renderChrome();
    renderDashboard();
    renderAcquisition();
    renderEvidence();
    renderCustody();
    renderCases();
    renderTimelineAndFindings();
    renderSystemDiagnostics();
    renderReporting();
    applyReadOnlyGuards();
  }

  function applyReadOnlyGuards() {
    const ro = Boolean(STATE.system && STATE.system.read_only_mode);
    $("pill-readonly").hidden = !ro;
    $("sidebar-mode-text").textContent = ro ? "Read-Only Peer Mode" : "Interactive Mode";
    $("dot-mode").className = ro ? "dot warn" : "dot";
    const mutatingIds = [
      "btn-start-acquire",
      "btn-run-correlate",
      "btn-run-recover",
    ];
    mutatingIds.forEach((id) => {
      const el = $(id);
      if (el) el.disabled = ro;
    });
  }

  function renderChrome() {
    const sys = STATE.system;
    const sum = STATE.summary;
    if (sys) {
      $("sidebar-version").textContent = `v${sys.vestara_version} · ${sys.platform_system}`;
      const diag = sys.diagnostics || {};
      const kPill = $("pill-kernel");
      if (diag.is_vestara_kernel && diag.kernel_protection_sysfs_present) {
        kPill.textContent = `Kernel: ${diag.kernel_release} (Protected)`;
        kPill.className = "status-pill ok";
      } else {
        kPill.textContent = `Kernel: ${diag.kernel_release || "Unknown"} (Non-VESTARA)`;
        kPill.className = "status-pill warn";
      }
    }

    if (sum && sum.case) {
      $("sidebar-case-id").textContent = sum.case.case_id;
      $("sidebar-case-meta").textContent = `${sum.case.examiner} · ${sum.case.title}`;
      $("nav-count-evidence").textContent = String((sum.evidence || []).length);
      $("nav-count-custody").textContent = String(((sum.custody || {}).entries || []).length);
      $("nav-count-findings").textContent = String((sum.findings || []).length);

      const cBadge = custodyBadgeInfo((sum.custody || {}).verification);
      const cPill = $("pill-custody");
      cPill.textContent = `Custody: ${cBadge.text}`;
      cPill.className = `status-pill ${cBadge.cls}`;
    } else {
      $("sidebar-case-id").textContent = "No Case Open";
      $("sidebar-case-meta").textContent = "Create or open a workspace";
      $("nav-count-evidence").textContent = "0";
      $("nav-count-custody").textContent = "0";
      $("nav-count-findings").textContent = "0";
      $("pill-custody").textContent = "Custody: No Case";
      $("pill-custody").className = "status-pill neutral";
    }
  }

  // ---- Module A: Dashboard -------------------------------------------------
  function renderDashboard() {
    const sys = STATE.system || {};
    const diag = sys.diagnostics || {};
    const sum = STATE.summary;

    // Real warnings banner
    const warns = [];
    if (sys.read_only_mode) {
      warns.push({
        cls: "warn",
        text: "Workstation is running in --read-only peer verification mode. Mutating operations are blocked; read-only verification and browsing remain active.",
      });
    }
    if (sum && sum.custody && sum.custody.verification) {
      const ver = sum.custody.verification;
      if (ver.status === "VALID_UNTRUSTED_KEY") {
        warns.push({
          cls: "warn",
          text: `Case signer key (${ver.signer_key_id || "unknown"}) is NOT registered in TrustedKeyStore. Trust the examiner public key under Chain of Custody before relying on verification.`,
        });
      } else if (!ver.valid) {
        warns.push({
          cls: "danger",
          text: `CUSTODY INTEGRITY ALERT: Chain verification status is ${ver.status}. Inspect Chain of Custody immediately.`,
        });
      }
    }
    (diag.warnings || []).slice(0, 4).forEach((w) => {
      warns.push({ cls: "warn", text: w });
    });

    $("dashboard-warnings").innerHTML = warns
      .map((w) => `<div class="alert-banner ${w.cls}">${esc(w.text)}</div>`)
      .join("");

    // KPIs
    if (sum) {
      const ev = sum.evidence || [];
      const ver = (sum.custody || {}).verification || {};
      const cBadge = custodyBadgeInfo(ver);
      $("kpi-evidence").textContent = String(ev.length);
      const verifiedOk = ev.filter(
        (e) =>
          e.verification_status === "VERIFIED_OK" ||
          e.verification_status === "VERIFIED_AT_ACQUISITION"
      ).length;
      $("kpi-evidence-sub").textContent = `${verifiedOk} verified intact`;

      $("kpi-custody").innerHTML = statusBadge(cBadge.text, cBadge.cls);
      $("kpi-custody-sub").textContent = `${ver.entries_checked || 0} entries · ${ver.checkpoints_checked || 0} checkpoints`;

      $("kpi-timeline").textContent = String((sum.timeline || []).length);
      $("kpi-artifacts-sub").textContent = `${(sum.artifacts || []).length} collected artifacts`;

      const findings = sum.findings || [];
      const crit = findings.filter((f) => f.severity === "CRITICAL").length;
      $("kpi-findings").textContent = String(findings.length);
      $("kpi-findings-sub").textContent = `${crit} CRITICAL · ${findings.length - crit} HIGH/OTHER`;
    } else {
      $("kpi-evidence").textContent = "0";
      $("kpi-evidence-sub").textContent = "No active case open";
      $("kpi-custody").textContent = "--";
      $("kpi-custody-sub").textContent = "Open a case workspace";
      $("kpi-timeline").textContent = "0";
      $("kpi-artifacts-sub").textContent = "0 collected artifacts";
      $("kpi-findings").textContent = "0";
      $("kpi-findings-sub").textContent = "Analytical conclusions";
    }

    $("kpi-devices").textContent = `${sys.protected_devices_count || 0} / ${sys.total_devices_count || 0}`;
    $("kpi-devices-sub").textContent = diag.kernel_protection_sysfs_present
      ? "Kernel sysfs latch active"
      : "Non-VESTARA host / no sysfs";

    // System KV
    $("dash-system-kv").innerHTML = [
      ["VESTARA Version", `<span class="mono">${esc(sys.vestara_version || "--")}</span>`],
      ["Kernel Release", `<span class="mono">${esc(diag.kernel_release || "--")}</span>`],
      [
        "Kernel Protection",
        diag.kernel_protection_sysfs_present
          ? statusBadge("ACTIVE", "ok")
          : statusBadge("UNAVAILABLE ON HOST", "warn"),
      ],
      [
        "Swap Posture",
        diag.swap_disabled ? statusBadge("DISABLED", "ok") : statusBadge("ACTIVE SWAP!", "danger"),
      ],
      [
        "Udev Guard Policy",
        `<span class="mono">${esc(diag.udev_guard_policy || "MISSING")}</span>`,
      ],
      [
        "Trusted Keys",
        `<span class="mono">${esc(sys.trusted_keys_active || 0)} trusted / ${esc(sys.trusted_keys_revoked || 0)} revoked</span>`,
      ],
      [
        "E01 Native Runtime",
        diag.e01_runtime_ready ? statusBadge("READY", "ok") : statusBadge("NOT READY ON HOST", "warn"),
      ],
    ]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
      .join("");

    // Active Case KV
    if (sum && sum.case) {
      const c = sum.case;
      $("dash-case-kv").innerHTML = [
        ["Case ID", `<span class="mono">${esc(c.case_id)}</span>`],
        ["Title", esc(c.title)],
        ["Examiner", esc(c.examiner)],
        ["Created (UTC)", `<span class="mono">${esc(c.created_at)}</span>`],
        ["Signing Key ID", `<span class="mono">${esc(c.key_id)}</span>`],
        ["Workspace Path", `<span class="mono">${esc(sum.case_dir || "--")}</span>`],
      ]
        .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
        .join("");
    } else {
      $("dash-case-kv").innerHTML =
        `<dt>Status</dt><dd>No case workspace is currently open. Use <strong>Case &amp; Operations</strong> to open or initialize a case.</dd>`;
    }

    // Recent custody
    const entries = ((sum && sum.custody && sum.custody.entries) || []).slice(-8).reverse();
    $("dash-custody-tbody").innerHTML = entries.length
      ? entries
          .map(
            (e) => `
          <tr>
            <td class="mono">#${esc(e.seq)}</td>
            <td class="mono">${esc(e.timestamp)}</td>
            <td>${statusBadge(e.action, e.action.includes("TAMPER") || e.action.includes("FAIL") ? "danger" : "info")}</td>
            <td>${esc(e.actor)}</td>
            <td class="mono">${esc(e.evidence_id || "--")}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No custody entries yet.</td></tr>`;

    renderJobsTable();
  }

  function renderJobsTable() {
    const tbody = $("dash-jobs-tbody");
    if (!STATE.jobs.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No background jobs submitted in this session.</td></tr>`;
      return;
    }
    tbody.innerHTML = STATE.jobs
      .slice(0, 8)
      .map((j) => {
        const cls =
          j.status === "COMPLETED"
            ? "ok"
            : j.status === "FAILED"
              ? "danger"
              : j.status === "RUNNING"
                ? "info"
                : "warn";
        const detail = j.error ? j.error : j.progress_message || "--";
        return `
          <tr>
            <td><strong>${esc(j.title)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted)">${esc(j.job_id)}</div></td>
            <td>${statusBadge(j.status, cls)}</td>
            <td>${esc(detail)}</td>
            <td class="mono">${esc(j.finished_at || "--")}</td>
          </tr>`;
      })
      .join("");
  }

  // ---- Module B: Evidence Acquisition --------------------------------------
  function renderAcquisition() {
    const devices = (STATE.system && STATE.system.diagnostics && STATE.system.diagnostics.block_devices) || [];
    const roMode = Boolean(STATE.system && STATE.system.read_only_mode);
    const tbody = $("acq-devices-tbody");
    if (!devices.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No Linux sysfs block devices discovered on this host. You may still acquire a forensic image file path below.</td></tr>`;
      return;
    }
    tbody.innerHTML = devices
      .map((d) => {
        const devPath = d.dev_path || (d.name ? `/dev/${d.name}` : "--");
        const isRo = Boolean(d.ro);
        const lockBadge = d.vestara_protected
          ? statusBadge("LOCKED RO", "ok")
          : statusBadge("UNLOCKED", "warn");
        const roBadge = isRo ? statusBadge("RO=1", "ok") : statusBadge("RW=0", "danger");
        const sysDisk = d.is_live_system_disk ? statusBadge("LIVE SYSTEM", "info") : "No";
        const canLock = !d.vestara_protected && !d.is_live_system_disk && !roMode;
        const lockBtn = canLock
          ? `<div style="display:flex;gap:6px;flex-wrap:wrap"><button class="btn btn-sm btn-danger btn-lock-dev" data-dev="${esc(devPath)}" type="button">Lock Read-Only</button><button class="btn btn-sm btn-ghost btn-use-dev" data-dev="${esc(devPath)}" type="button">Use Source</button></div>`
          : `<button class="btn btn-sm btn-ghost btn-use-dev" data-dev="${esc(devPath)}" type="button">Use Source</button>`;
        return `
          <tr>
            <td class="mono"><strong>${esc(devPath)}</strong></td>
            <td>${esc(d.model || "--")} ${d.serial ? `<span class="mono">(${esc(d.serial)})</span>` : ""}</td>
            <td class="mono">${esc(formatBytes(d.size_bytes))}</td>
            <td>${roBadge}</td>
            <td>${lockBadge}</td>
            <td>${sysDisk}</td>
            <td>${lockBtn}</td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".btn-lock-dev").forEach((btn) => {
      btn.addEventListener("click", () => {
        const dev = btn.dataset.dev;
        openConfirmModal(
          `Designate ${dev} as irreversibly read-only (vestara_protected=1) for the remainder of this boot session? This cannot be undone without rebooting.`,
          async () => {
            try {
              const res = await apiPost("/api/devices/protect", { device: dev, confirm: true });
              toast(`Device ${dev} locked: ${res.protection_state}`, "ok");
              await loadAll();
            } catch (err) {
              toast(`Protection failed: ${err.message}`, "danger");
            }
          }
        );
      });
    });

    tbody.querySelectorAll(".btn-use-dev").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("acq-source").value = btn.dataset.dev;
        toast(`Selected source ${btn.dataset.dev}`, "info");
      });
    });
  }

  // ---- Module C: Evidence Inventory ----------------------------------------
  function renderEvidence() {
    const evList = (STATE.summary && STATE.summary.evidence) || [];
    const query = ($("ev-search").value || "").trim().toLowerCase();
    const roMode = Boolean(STATE.system && STATE.system.read_only_mode);
    const filtered = evList.filter((e) => {
      if (!query) return true;
      return (
        String(e.evidence_id).toLowerCase().includes(query) ||
        String(e.label).toLowerCase().includes(query) ||
        String(e.sha256).toLowerCase().includes(query)
      );
    });

    const tbody = $("ev-tbody");
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No evidence items registered in the active case.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((e) => {
        const stCls = evidenceStatusClass(e.verification_status);
        return `
          <tr>
            <td class="mono"><strong>${esc(e.evidence_id)}</strong></td>
            <td>${esc(e.label)}</td>
            <td>${statusBadge(String(e.image_format || "raw").toUpperCase(), "info")}</td>
            <td class="mono" style="font-size:11px">${esc(e.protection_state)}</td>
            <td class="mono">${esc(formatBytes(e.size_bytes))}</td>
            <td><span class="hash-chip" title="${esc(e.sha256)}">${esc(shortHash(e.sha256))}</span></td>
            <td>${statusBadge(e.verification_status, stCls)}</td>
            <td>
              <div style="display:flex;gap:6px;flex-wrap:wrap">
                <button class="btn btn-sm btn-ghost btn-ev-inspect" data-eid="${esc(e.evidence_id)}" type="button">Inspect</button>
                <button class="btn btn-sm btn-secondary btn-ev-verify-ro" data-eid="${esc(e.evidence_id)}" type="button">Peer Verify (RO)</button>
                <button class="btn btn-sm btn-primary btn-ev-verify-rw" data-eid="${esc(e.evidence_id)}" type="button" ${roMode ? "disabled" : ""}>Audited Verify</button>
              </div>
            </td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".btn-ev-inspect").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = evList.find((x) => x.evidence_id === btn.dataset.eid);
        if (item) showEvidenceDetail(item, null);
      });
    });

    tbody.querySelectorAll(".btn-ev-verify-ro").forEach((btn) => {
      btn.addEventListener("click", () => runEvidenceVerify(btn.dataset.eid, true));
    });

    tbody.querySelectorAll(".btn-ev-verify-rw").forEach((btn) => {
      btn.addEventListener("click", () => runEvidenceVerify(btn.dataset.eid, false));
    });
  }

  function showEvidenceDetail(item, verifyResult) {
    $("ev-detail-panel").hidden = false;
    $("ev-detail-title").textContent = `Evidence Details — ${item.evidence_id}`;
    $("ev-detail-kv").innerHTML = [
      ["Evidence ID", `<span class="mono">${esc(item.evidence_id)}</span>`],
      ["Label", esc(item.label)],
      ["Format / Segments", `<span class="mono">${esc(item.image_format)} (${esc(item.segment_count || 1)} segment(s))</span>`],
      ["Source Path", `<span class="mono">${esc(item.source_path)}</span>`],
      ["Stored Image Path", `<span class="mono">${esc(item.container_relpath || item.image_path)}</span>`],
      ["Size (Bytes)", `<span class="mono">${esc(item.size_bytes)} (${esc(formatBytes(item.size_bytes))})</span>`],
      ["SHA-256", `<span class="mono">${esc(item.sha256)}</span>`],
      ["BLAKE2b-512", `<span class="mono">${esc(item.blake2b)}</span>`],
      ["Protection State", `<span class="mono">${esc(item.protection_state)}</span>`],
      ["Acquired At (UTC)", `<span class="mono">${esc(item.acquired_at)}</span>`],
      ["Last Verified (UTC)", `<span class="mono">${esc(item.verified_at || "Never re-verified")}</span>`],
      ["Verification Status", statusBadge(item.verification_status, evidenceStatusClass(item.verification_status))],
    ]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
      .join("");

    const outBox = $("ev-verify-output");
    if (verifyResult) {
      outBox.hidden = false;
      outBox.textContent = JSON.stringify(verifyResult, null, 2);
    } else {
      outBox.hidden = true;
    }
  }

  async function runEvidenceVerify(evidenceId, readOnly) {
    const modeLabel = readOnly ? "Read-Only Peer Verify" : "Audited Verify";
    toast(`Running ${modeLabel} on ${evidenceId}...`, "info");
    try {
      const res = await apiPost("/api/evidence/verify", {
        evidence_id: evidenceId,
        read_only: readOnly,
        async: false,
      });
      await loadAll();
      const item = ((STATE.summary && STATE.summary.evidence) || []).find(
        (x) => x.evidence_id === evidenceId
      );
      if (item) showEvidenceDetail(item, res);
      if (res.passed) {
        toast(`${evidenceId} PASSED (${res.verification_status}, audit=${res.audit_persistence})`, "ok");
      } else {
        toast(
          `${evidenceId} FAILED: ${res.verification_status || res.outcome}`,
          "danger"
        );
      }
    } catch (err) {
      toast(`Verification error: ${err.message}`, "danger");
    }
  }

  // ---- Module D: Chain of Custody & Trust ----------------------------------
  function renderCustody() {
    const custody = (STATE.summary && STATE.summary.custody) || null;
    const ver = custody && custody.verification;
    renderCustodyVerdict(ver);

    // Trusted Key Store table
    const keys = (STATE.system && STATE.system.trusted_keys) || [];
    const roMode = Boolean(STATE.system && STATE.system.read_only_mode);
    const tBody = $("trust-keys-tbody");
    tBody.innerHTML = keys.length
      ? keys
          .map((k) => {
            const cls = k.status === "TRUSTED" ? "ok" : "danger";
            const revBtn =
              k.status === "TRUSTED"
                ? `<button class="btn btn-sm btn-danger btn-revoke-key" data-kid="${esc(k.key_id)}" type="button" ${roMode ? "disabled" : ""}>Revoke</button>`
                : `<span class="mono" style="color:var(--text-muted)">Revoked</span>`;
            return `
              <tr>
                <td class="mono">${esc(k.key_id)}</td>
                <td>${esc(k.label || "--")}</td>
                <td>${statusBadge(k.status, cls)}</td>
                <td>${revBtn}</td>
              </tr>`;
          })
          .join("")
      : `<tr><td colspan="4" class="empty-cell">No trusted public keys registered in TrustedKeyStore.</td></tr>`;

    tBody.querySelectorAll(".btn-revoke-key").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await apiPost("/api/trust/revoke", { key_id: btn.dataset.kid });
          toast(`Revoked key ${btn.dataset.kid}`, "warn");
          await loadAll();
        } catch (err) {
          toast(`Revoke failed: ${err.message}`, "danger");
        }
      });
    });

    // Custody journal + checkpoints
    const entries = (custody && custody.entries) || [];
    const checkpoints = (custody && custody.checkpoints) || [];
    const cpBySeq = new Map();
    checkpoints.forEach((cp) => cpBySeq.set(cp.up_to_seq, cp));

    const jBody = $("custody-journal-tbody");
    jBody.innerHTML = entries.length
      ? entries
          .map((e) => {
            const cp = cpBySeq.get(e.seq);
            const cpCell = cp
              ? statusBadge(`Ed25519 #${cp.checkpoint_id}`, "ok")
              : `<span style="color:var(--text-muted)">--</span>`;
            return `
              <tr>
                <td class="mono">#${esc(e.seq)}</td>
                <td class="mono">${esc(e.timestamp)}</td>
                <td>${statusBadge(e.action, e.action.includes("TAMPER") || e.action.includes("FAIL") ? "danger" : "info")}</td>
                <td>${esc(e.actor)}</td>
                <td class="mono">${esc(e.evidence_id || "--")}</td>
                <td><span class="hash-chip" title="${esc(e.entry_hash)}">${esc(shortHash(e.entry_hash))}</span></td>
                <td>${cpCell}</td>
              </tr>`;
          })
          .join("")
      : `<tr><td colspan="7" class="empty-cell">Open a case to inspect its chain-of-custody journal.</td></tr>`;
  }

  function renderCustodyVerdict(ver) {
    if (!ver) {
      $("custody-verdict-kv").innerHTML = `<dt>Status</dt><dd>No active case open.</dd>`;
      $("custody-errors-box").innerHTML = "";
      return;
    }
    const badge = custodyBadgeInfo(ver);
    $("custody-verdict-kv").innerHTML = [
      ["Verification Status", statusBadge(ver.status || badge.text, badge.cls)],
      ["Cryptographically Valid", ver.valid ? statusBadge("YES", "ok") : statusBadge("NO", "danger")],
      ["Trusted Signer", ver.trusted_signer ? statusBadge("TRUSTED", "ok") : statusBadge("UNTRUSTED", "warn")],
      ["Entries Checked", `<span class="mono">${esc(ver.entries_checked)}</span>`],
      ["Checkpoints Checked", `<span class="mono">${esc(ver.checkpoints_checked)}</span>`],
      ["Uncheckpointed Tail", `<span class="mono">${esc(ver.uncheckpointed_tail_count)}</span>`],
      ["Signer Key ID", `<span class="mono">${esc(ver.signer_key_id || "--")}</span>`],
    ]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
      .join("");

    const errs = ver.errors || [];
    $("custody-errors-box").innerHTML = errs
      .map((e) => `<div class="alert-banner danger">${esc(e)}</div>`)
      .join("");
  }

  // ---- Module E: Cases & Operations ----------------------------------------
  function renderCases() {
    const tbody = $("cases-list-tbody");
    tbody.innerHTML = STATE.cases.length
      ? STATE.cases
          .map((c) => {
            const btn = c.active
              ? statusBadge("ACTIVE", "ok")
              : `<button class="btn btn-sm btn-secondary btn-open-discovered" data-dir="${esc(c.case_dir)}" type="button">Open</button>`;
            return `
              <tr>
                <td class="mono"><strong>${esc(c.case_id)}</strong></td>
                <td>${esc(c.title)}</td>
                <td>${esc(c.examiner)}</td>
                <td class="mono">${esc(c.evidence_count)}</td>
                <td>${btn}</td>
              </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No cases discovered. Initialize a new case or open a path above.</td></tr>`;

    tbody.querySelectorAll(".btn-open-discovered").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await apiPost("/api/cases/open", { case_dir: btn.dataset.dir });
          toast(`Opened case workspace: ${btn.dataset.dir}`, "ok");
          await loadAll();
        } catch (err) {
          toast(`Failed to open case: ${err.message}`, "danger");
        }
      });
    });

    // Populate offline playbooks selector
    const pbSelect = $("pb-select");
    const offlinePlaybooks = STATE.playbooks.filter((p) => p.acquisition_mode === "offline");
    const list = offlinePlaybooks.length ? offlinePlaybooks : STATE.playbooks;
    pbSelect.innerHTML = list.length
      ? list
          .map(
            (p) =>
              `<option value="${esc(p.path)}">${esc(p.playbook_id)} — ${esc(p.title)} (${esc(p.steps_count)} steps)</option>`
          )
          .join("")
      : `<option value="">No YAML playbooks found</option>`;
  }

  // ---- Module F: Timeline & MITRE ATT&CK -----------------------------------
  function renderTimelineAndFindings() {
    const findings = (STATE.summary && STATE.summary.findings) || [];
    const timeline = (STATE.summary && STATE.summary.timeline) || [];

    // Populate event type dropdown once
    const typeSelect = $("tl-type-filter");
    const currentType = typeSelect.value;
    const types = Array.from(new Set(timeline.map((t) => t.event_type))).sort();
    typeSelect.innerHTML =
      `<option value="">All Event Types (${types.length})</option>` +
      types.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
    if (types.includes(currentType)) typeSelect.value = currentType;

    // Filter findings
    const sevFilter = $("finding-sev-filter").value;
    const fQuery = ($("finding-search").value || "").trim().toLowerCase();
    const filteredFindings = findings.filter((f) => {
      if (sevFilter && f.severity !== sevFilter) return false;
      if (!fQuery) return true;
      return (
        `${f.rule_id} ${f.title} ${f.mitre_tactic} ${f.mitre_technique} ${f.rationale}`
          .toLowerCase()
          .includes(fQuery)
      );
    });

    const fContainer = $("findings-cards-container");
    if (!filteredFindings.length) {
      fContainer.innerHTML = `<div class="hint-text">No MITRE ATT&amp;CK correlation findings match the current filter. Collect artifacts and run Correlation Engine under Case &amp; Operations.</div>`;
    } else {
      fContainer.innerHTML = filteredFindings
        .map((f) => {
          const isCrit = f.severity === "CRITICAL";
          const provHtml = (f.provenance || [])
            .map(
              (p) =>
                `<li class="mono">${esc(p.artifact_id)} [${esc(p.acquisition_mode)}] SHA-256: ${esc(p.artifact_sha256)}</li>`
            )
            .join("");
          return `
            <div class="finding-card ${isCrit ? "crit" : ""}">
              <div class="finding-head">
                ${statusBadge(f.severity, isCrit ? "danger" : "warn")}
                <span class="finding-title">${esc(f.rule_id)}: ${esc(f.title)}</span>
                ${statusBadge((f.acquisition_modes || []).join(", "), "info")}
              </div>
              <div class="finding-meta">
                <strong>MITRE ATT&amp;CK:</strong> ${esc(f.mitre_tactic)} — <span class="mono">${esc(f.mitre_technique)}</span>
              </div>
              <div class="finding-meta">${esc(f.rationale)}</div>
              <div class="finding-meta mono" style="font-size:11px">
                Window: ${esc(f.first_seen)} &rarr; ${esc(f.last_seen)} · Events: ${(f.event_ids || []).length}
              </div>
              <details class="finding-prov">
                <summary>Cryptographic Artifact Provenance (${(f.provenance || []).length} artifact(s))</summary>
                <ul>${provHtml}</ul>
              </details>
            </div>`;
        })
        .join("");
    }

    // Filter timeline
    const modeFilter = $("tl-mode-filter").value;
    const typeFilter = $("tl-type-filter").value;
    const tlQuery = ($("tl-search").value || "").trim().toLowerCase();
    const filteredTl = timeline.filter((t) => {
      if (modeFilter && t.acquisition_mode !== modeFilter) return false;
      if (typeFilter && t.event_type !== typeFilter) return false;
      if (!tlQuery) return true;
      return `${t.timestamp} ${t.event_type} ${t.actor} ${t.subject} ${t.summary}`
        .toLowerCase()
        .includes(tlQuery);
    });

    const tlBody = $("tl-tbody");
    tlBody.innerHTML = filteredTl.length
      ? filteredTl
          .map(
            (t) => `
          <tr>
            <td class="mono">${esc(t.timestamp)}</td>
            <td>${statusBadge(t.acquisition_mode, t.acquisition_mode === "live" ? "warn" : "info")}</td>
            <td class="mono">${esc(t.event_type)}</td>
            <td class="mono">${esc(t.actor)}</td>
            <td class="mono">${esc(t.subject)}</td>
            <td>${esc(t.summary)}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="empty-cell">No timeline events match the current filter.</td></tr>`;
  }

  // ---- Module G: System & Security -----------------------------------------
  function renderSystemDiagnostics() {
    const sys = STATE.system;
    if (!sys) return;
    const d = sys.diagnostics || {};

    const checks = [
      ["Kernel Release", d.is_vestara_kernel ? "ok" : "warn", d.kernel_release],
      [
        "Kernel Evidence Protection Sysfs",
        d.kernel_protection_sysfs_present ? "ok" : "warn",
        d.kernel_protection_sysfs_present ? "Present (/sys/block/*/vestara_protected)" : "Not present on host",
      ],
      [
        "Boot Auto-Protect (block.autoprotect)",
        d.kernel_autoprotect_enabled === true ? "ok" : "info",
        d.kernel_autoprotect_enabled === null || d.kernel_autoprotect_enabled === undefined
          ? "Unavailable on host"
          : String(d.kernel_autoprotect_enabled),
      ],
      [
        "Module Signature Enforcement",
        d.kernel_module_sig_enforced ? "ok" : "warn",
        d.kernel_module_sig_enforced ? "Enforced (sig_enforce=1)" : "Not enforced / unavailable",
      ],
      ["Kernel Lockdown Mode", d.kernel_lockdown_mode === "integrity" ? "ok" : "info", d.kernel_lockdown_mode],
      ["Swap Posture", d.swap_disabled ? "ok" : "danger", d.swap_disabled ? "Disabled (noswap)" : "ACTIVE SWAP DETECTED"],
      [
        "Udev Automount Guard Policy",
        d.udev_guard_rules_present ? "ok" : "warn",
        d.udev_guard_policy || "MISSING",
      ],
      [
        "Production Cryptography (python3-cryptography)",
        d.production_crypto_available ? "ok" : "warn",
        d.production_crypto_available ? "Available (C backend)" : "Not installed (test fallback only)",
      ],
      [
        "Isolated Private Key Store",
        "info",
        `${d.key_store_dir} (${sys.trusted_keys_active} active / ${sys.trusted_keys_revoked} revoked)`,
      ],
      [
        "Native Artifact Manifest",
        d.native_manifest_valid ? "ok" : "warn",
        d.native_manifest_present
          ? `${d.native_manifest_path} (${d.native_manifest_valid ? "valid" : d.native_manifest_error})`
          : "Not installed on host",
      ],
      [
        "Isolated Python Tree",
        d.python_src_isolated_ok ? "ok" : "warn",
        `${d.python_src_root} (${(d.python_src_issues || []).length} issue(s))`,
      ],
      [
        "E01 Production Runtime Ready",
        d.e01_runtime_ready ? "ok" : "warn",
        d.e01_runtime_ready ? "All native binaries, tools, and crypto verified" : "Missing Linux/native E01 runtime components",
      ],
    ];

    $("doctor-checks-tbody").innerHTML = checks
      .map(
        ([label, cls, val]) => `
        <tr>
          <td><strong>${esc(label)}</strong></td>
          <td>${statusBadge(cls.toUpperCase(), cls)}</td>
          <td class="mono">${esc(val)}</td>
        </tr>`
      )
      .join("");

    const tools = d.ewf_tools || {};
    $("doctor-tools-tbody").innerHTML = Object.keys(tools)
      .sort()
      .map((name) => {
        const info = tools[name];
        return `
          <tr>
            <td class="mono">${esc(name)}</td>
            <td>${info.found ? statusBadge("FOUND", "ok") : statusBadge("MISSING", "warn")}</td>
            <td class="mono">${esc(info.resolved_path || "--")}</td>
          </tr>`;
      })
      .join("");
  }

  async function loadAuditLog() {
    const statusEl = $("audit-log-status");
    const preEl = $("audit-log-pre");
    try {
      const data = await apiGet("/api/system/audit-log");
      if (!data.available) {
        statusEl.textContent = data.reason || "Kernel audit log unavailable.";
        preEl.hidden = true;
        return;
      }
      statusEl.textContent = `Showing ${data.entries.length} of ${data.total_matched} VESTARA-EVIDENCE-PROTECT kernel log entries:`;
      preEl.hidden = false;
      preEl.textContent = data.entries.length
        ? data.entries.join("\n")
        : "(No VESTARA-EVIDENCE-PROTECT kernel events recorded in this session yet.)";
    } catch (err) {
      statusEl.textContent = `Failed to load audit log: ${err.message}`;
      preEl.hidden = true;
    }
  }

  // ---- Module H: Reporting -------------------------------------------------
  function renderReporting() {
    const sum = STATE.summary;
    const htmlLink = $("link-open-html-report");
    const dlBtn = $("btn-download-json");
    if (!sum || !sum.case) {
      htmlLink.style.pointerEvents = "none";
      htmlLink.style.opacity = "0.45";
      dlBtn.disabled = true;
      $("report-summary-kv").innerHTML = `<dt>Status</dt><dd>Open a case to preview or export reports.</dd>`;
      return;
    }
    htmlLink.style.pointerEvents = "auto";
    htmlLink.style.opacity = "1";
    dlBtn.disabled = false;
    $("report-summary-kv").innerHTML = [
      ["Case ID", `<span class="mono">${esc(sum.case.case_id)}</span>`],
      ["Evidence Items", `<span class="mono">${(sum.evidence || []).length}</span>`],
      ["Collected Artifacts", `<span class="mono">${(sum.artifacts || []).length}</span>`],
      ["Timeline Events", `<span class="mono">${(sum.timeline || []).length}</span>`],
      ["ATT&CK Findings", `<span class="mono">${(sum.findings || []).length}</span>`],
      ["Custody Status", statusBadge(sum.custody.verification.status, custodyBadgeInfo(sum.custody.verification).cls)],
    ]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
      .join("");
  }

  // ---- Confirm Modal -------------------------------------------------------
  function openConfirmModal(message, onConfirm) {
    $("modal-message").textContent = message;
    STATE.pendingConfirmFn = onConfirm;
    $("confirm-modal").hidden = false;
  }

  function closeConfirmModal() {
    $("confirm-modal").hidden = true;
    STATE.pendingConfirmFn = null;
  }

  // ---- Event Wiring --------------------------------------------------------
  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.jump));
    });

    $("btn-refresh-all").addEventListener("click", () => {
      loadAll().then(() => toast("Workstation state refreshed.", "info"));
    });
    $("btn-refresh-jobs").addEventListener("click", () => loadAll());
    $("btn-refresh-devices").addEventListener("click", () => loadAll());
    $("btn-rerun-doctor").addEventListener("click", () => {
      loadAll().then(() => toast("Diagnostics re-evaluated.", "ok"));
    });
    $("btn-refresh-audit-log").addEventListener("click", () => loadAuditLog());
    $("btn-close-ev-detail").addEventListener("click", () => {
      $("ev-detail-panel").hidden = true;
    });

    $("modal-cancel").addEventListener("click", closeConfirmModal);
    $("modal-confirm").addEventListener("click", async () => {
      const fn = STATE.pendingConfirmFn;
      closeConfirmModal();
      if (fn) await fn();
    });

    // Acquisition format toggle
    $("acq-format").addEventListener("change", () => {
      const isE01 = $("acq-format").value === "e01";
      document.querySelectorAll(".e01-only").forEach((el) => {
        el.hidden = !isE01;
      });
    });

    // Acquisition form submit
    $("form-acquire").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const box = $("acq-result-box");
      try {
        const res = await apiPost("/api/evidence/acquire", {
          source: $("acq-source").value.trim(),
          evidence_id: $("acq-evidence-id").value.trim(),
          label: $("acq-label").value.trim(),
          format: $("acq-format").value,
          compression: $("acq-compression").value,
          error_policy: $("acq-error-policy").value,
          actor: $("acq-actor").value.trim(),
          require_block_protection: $("acq-require-prot").checked,
          async: true,
        });
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        toast(`Acquisition job ${res.job_id} queued.`, "info");
        await loadAll();
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Acquisition rejected: ${err.message}`, "danger");
      }
    });

    // Evidence search
    $("ev-search").addEventListener("input", renderEvidence);

    // Custody verify button
    $("btn-verify-custody").addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/custody/verify", {
          trusted_pubkey: $("custody-pubkey-input").value.trim() || null,
        });
        renderCustodyVerdict(res);
        toast(`Custody chain status: ${res.status}`, res.valid && res.trusted_signer ? "ok" : "warn");
      } catch (err) {
        toast(`Custody verify failed: ${err.message}`, "danger");
      }
    });

    // Trust add
    $("form-trust-add").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiPost("/api/trust/add", {
          pubkey: $("trust-pubkey").value.trim(),
          label: $("trust-label").value.trim(),
        });
        $("trust-pubkey").value = "";
        $("trust-label").value = "";
        toast(`Trusted key ${res.key_id} added.`, "ok");
        await loadAll();
      } catch (err) {
        toast(`Failed to add trusted key: ${err.message}`, "danger");
      }
    });

    // Manifest export & verify
    $("form-manifest-export").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const box = $("manifest-result-box");
      try {
        const res = await apiPost("/api/manifest/export", {
          output: $("manifest-export-path").value.trim(),
        });
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        $("manifest-verify-path").value = res.output;
        toast("Signed manifest exported.", "ok");
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Manifest export failed: ${err.message}`, "danger");
      }
    });

    $("form-manifest-verify").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const box = $("manifest-result-box");
      try {
        const res = await apiPost("/api/manifest/verify", {
          manifest_path: $("manifest-verify-path").value.trim(),
          trusted_pubkey: $("custody-pubkey-input").value.trim() || null,
        });
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        toast(
          `Manifest verify: ${res.status}`,
          res.valid && res.trusted_signer ? "ok" : "danger"
        );
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Manifest verify failed: ${err.message}`, "danger");
      }
    });

    // Open case path
    $("form-open-case").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiPost("/api/cases/open", {
          case_dir: $("open-case-dir").value.trim(),
        });
        toast(`Opened case ${res.summary.case.case_id}`, "ok");
        await loadAll();
      } catch (err) {
        toast(`Open case failed: ${err.message}`, "danger");
      }
    });

    // Create case
    $("form-create-case").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiPost("/api/cases/create", {
          case_id: $("new-case-id").value.trim(),
          examiner: $("new-case-examiner").value.trim(),
          title: $("new-case-title").value.trim(),
          case_dir: $("new-case-dir").value.trim(),
          description: $("new-case-desc").value.trim(),
          auto_trust: $("new-case-autotrust").checked,
        });
        toast(`Initialized case ${res.summary.case.case_id} (key ${res.key_id})`, "ok");
        $("form-create-case").reset();
        $("new-case-autotrust").checked = true;
        await loadAll();
      } catch (err) {
        toast(`Create case failed: ${err.message}`, "danger");
      }
    });

    // Offline playbook
    $("form-playbook-offline").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const box = $("pb-result-box");
      try {
        const res = await apiPost("/api/playbook/run-offline", {
          playbook: $("pb-select").value,
          mounted_root: $("pb-mounted-root").value.trim(),
        });
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        toast(`Collected ${res.artifacts_collected.length} offline artifact(s).`, "ok");
        await loadAll();
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Offline playbook failed: ${err.message}`, "danger");
      }
    });

    // Correlate & Recover
    $("btn-run-correlate").addEventListener("click", async () => {
      const box = $("ops-result-box");
      try {
        const res = await apiPost("/api/correlate", {});
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        toast(
          `Correlation complete: ${res.timeline_events_count} events, ${res.findings_count} ATT&CK findings.`,
          "ok"
        );
        await loadAll();
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Correlation failed: ${err.message}`, "danger");
      }
    });

    $("btn-run-recover").addEventListener("click", async () => {
      const box = $("ops-result-box");
      try {
        const res = await apiPost("/api/case/recover", { verify_segment_digests: true });
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        toast(`Recovery completed (${res.items.length} item(s) inspected).`, "ok");
        await loadAll();
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Recovery failed: ${err.message}`, "danger");
      }
    });

    // Timeline & Findings filters
    ["finding-sev-filter", "finding-search", "tl-mode-filter", "tl-type-filter", "tl-search"].forEach(
      (id) => {
        $(id).addEventListener("input", renderTimelineAndFindings);
        $(id).addEventListener("change", renderTimelineAndFindings);
      }
    );

    // Report export & JSON download
    $("form-report-export").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const box = $("report-export-result");
      try {
        const res = await apiPost("/api/report/export", {
          output_dir: $("report-output-dir").value.trim(),
        });
        box.hidden = false;
        box.textContent = JSON.stringify(res, null, 2);
        toast("Signed report package exported.", "ok");
        await loadAll();
      } catch (err) {
        box.hidden = false;
        box.textContent = `ERROR: ${err.message}`;
        toast(`Report export failed: ${err.message}`, "danger");
      }
    });

    $("btn-download-json").addEventListener("click", () => {
      if (!STATE.summary) return;
      const blob = new Blob([JSON.stringify(STATE.summary, null, 2) + "\n"], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${STATE.summary.case.case_id || "vestara-case"}-summary.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });
    // Authentication form
    const authForm = $("form-auth-login");
    if (authForm) {
      authForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const tokInput = $("auth-token-input");
        const token = tokInput ? tokInput.value.trim() : "";
        if (!token) return;
        try {
          const res = await apiPost("/api/auth/login", { token });
          CSRF_TOKEN = res.csrf_token || "";
          if (tokInput) tokInput.value = "";
          hideAuthModal();
          toast("Workstation session authenticated.", "ok");
          await loadAll();
        } catch (err) {
          showAuthModal(err.message || "Authentication failed.");
        }
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    if (!CSRF_TOKEN) {
      showAuthModal("");
    } else {
      loadAll();
    }
  });
})();
