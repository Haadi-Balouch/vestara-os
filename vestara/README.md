# `vestara` — Userspace DFIR Engine & CLI

`SPDX-License-Identifier: GPL-3.0-or-later`

All original userspace Python code for **VESTARA OS**. Pre-installed into `/usr/lib/python3/dist-packages/vestara` and `/usr/local/bin/vestara` inside the VESTARA Live ISO ([ADR 0006](../docs/adr/0006-debian-packaged-python-dependencies-only.md)).

## Package Layout

```text
vestara/
├── playbooks/
│   ├── disk-image-offline.yaml          # Offline mounted-disk forensic collection playbook
│   └── linux-compromise-live.yaml       # Live remote-host SSH volatile triage playbook
├── rules/
│   └── linux-compromise-rules.yaml      # MITRE ATT&CK correlation rules (VESTARA-RULE-001..008)
├── src/vestara/
│   ├── common/                          # UTC time normalization, dual SHA-256/BLAKE2b hashing, RFC 8032 Ed25519
│   ├── case/                            # SQLite case database & workspace manager (db.py)
│   ├── evidence/                        # Protection gate, acquisition, verification, mount planner, custody & manifests
│   ├── orchestrator/                    # Playbook parser, runner, OfflineCollector & LiveSshCollector
│   ├── correlation/                     # Artifact parsers, UTC timeline & MITRE ATT&CK rule engine
│   ├── reporting/                       # Self-contained HTML report & signed bundle exporter
│   ├── dashboard/                       # Local-only (127.0.0.1) HTTP web dashboard
│   └── cli/                             # `vestara` command-line interface (main.py)
└── tests/unit/
    ├── test_smoke.py                    # CLI & version smoke tests
    ├── test_evidence_engine.py          # Protection gate, acquisition, tamper detection, Ed25519 & custody tests
    └── test_orchestrator_correlation_reporting.py  # Offline/Live separation, correlation, HTML report & dashboard tests
```

## CLI Reference

```bash
vestara case init <case_dir> --case-id <id> --examiner <name> [--title <title>]
vestara case info <case_dir>

vestara evidence check-protection <device>
vestara evidence protect <device>
vestara evidence acquire <case_dir> <source> --evidence-id <id> --label <label>
vestara evidence verify <case_dir> <evidence_id> [--image <override_path>]

vestara playbook run-offline <case_dir> <playbook.yaml> <mounted_root>
vestara playbook run-live <case_dir> <playbook.yaml> <host> [--user root] [--port 22]

vestara correlate <case_dir>
vestara report <case_dir> <output_dir>
vestara dashboard <case_dir> [--port 8484]

vestara custody verify <case_dir>
vestara manifest export <case_dir> <output.json>
vestara manifest verify <manifest.json>
```

## Running Unit Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests/unit -p "test_*.py" -v
```
