# Architecture (draft)

> [!NOTE]
> Skeleton only. This document grows as each component is designed. Decisions
> are recorded in [`adr/`](adr/README.md).

```mermaid
flowchart TB
    subgraph OS["VESTARA OS (live ISO)"]
        K["Custom 6.12 kernel<br/>+ Evidence Device Protection"]
        LB["Debian Live Build image<br/>no automount, read-only defaults"]
    end
    subgraph PY["vestara Python package"]
        CASE["case/ (SQLite case model)"]
        EV["evidence/<br/>devices, protection, acquire,<br/>verify, custody, manifest"]
        OR["orchestrator/<br/>playbooks + runner"]
        OFF["collectors/offline"]
        LIVE["collectors/live_ssh"]
        COR["correlation/<br/>timeline, rules, provenance"]
        REP["reporting/ + dashboard/"]
    end
    TARGET["Running target host<br/>(SSH)"]

    EV -- "designate + verify (abort if not protected)" --> K
    OR --> OFF
    OR --> LIVE
    LIVE --> TARGET
    OFF --> EV
    EV --> CASE
    OFF --> COR
    LIVE --> COR
    COR --> CASE
    CASE --> REP
```

## Trust boundaries (to be expanded)

1. **Evidence device ↔ kernel.** The only boundary where VESTARA claims
   protection. It is a software control (see [limitations](limitations.md)).
2. **VESTARA ↔ live target.** The target is assumed compromised, and its
   output is untrusted data.
3. **Dashboard ↔ browser.** The dashboard binds to `127.0.0.1` only.
