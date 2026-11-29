# `vestara` — Userspace DFIR Engine, Native E01 Runtime & CLI (`v0.2.0`)

`SPDX-License-Identifier: GPL-3.0-or-later`

All original userspace Python and native C11 code for **VESTARA OS**. Packaged offline as `vestara-tools_0.2.0-1_amd64.deb` ([ADR 0006](../docs/adr/0006-debian-packaged-python-dependencies-only.md)) and installed into:
- `/usr/share/vestara/python/vestara/` — isolated, symlink-free private Python tree (`root:root`, `0755`/`0644`)
- `/usr/bin/vestara` — isolated CLI launcher (`#!/usr/bin/python3 -I`, `sys.path[0]` prepend + containment check)
- `/usr/lib/python3/dist-packages/vestara.pth` — deterministic prepend-precedence hook for library imports
- `/usr/lib/vestara/libvestara_ewf_shim.so` & `/usr/lib/vestara/vestara_ewf_sandbox_launcher` — hardened `0555` `root:root` ELF artifacts
- `/usr/share/vestara/native-artifacts.json` — post-strip native artifact integrity reference manifest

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
│   ├── case/                            # SQLite Schema v3 case database, workspace manager & v1/v2->v3 migration
│   ├── diagnostics/                     # Read-only `vestara doctor` system & native-artifact posture checks
│   ├── evidence/                        # Protection gate, raw + E01 acquire/verify, durability/recovery, Mode 1 sandbox, custody & manifests
│   │   └── _native/                     # Hardened C11 libewf shim & Mode 1 namespace/pivot_root sandbox launcher + ELF build gates
│   ├── orchestrator/                    # Playbook parser, runner, OfflineCollector & LiveSshCollector
│   ├── correlation/                     # Artifact parsers, UTC timeline & MITRE ATT&CK rule engine
│   ├── reporting/                       # Self-contained HTML report & signed bundle exporter
│   ├── dashboard/                       # Local-only (127.0.0.1) HTTP web dashboard
│   └── cli/                             # `vestara` command-line interface (main.py)
└── tests/unit/                          # 14 unit & integration test modules (raw, E01, Mode 1, recovery, packaging, doctor)
```

## CLI Reference

```bash
vestara --version
sudo vestara doctor

vestara case init <case_dir> --case-id <id> --examiner <name> [--title <title>]
vestara case info <case_dir>
vestara case migrate <case_dir> [--verify-files] [--quarantine-anomalies]
sudo vestara case recover <case_dir> [--verify-segment-digests] [--fail-on-inconsistent]

vestara evidence check-protection <device>
sudo vestara evidence protect <device>
sudo vestara evidence acquire <case_dir> <source> --evidence-id <id> --label <label> [--format raw|e01]
sudo vestara evidence verify <case_dir> <evidence_id>

vestara playbook run-offline <case_dir> <playbook.yaml> <mounted_root>
vestara playbook run-live <case_dir> <playbook.yaml> <host> [--user root] [--port 22]

vestara correlate <case_dir>
vestara report <case_dir> <output_dir>
vestara dashboard <case_dir> [--port 8484]

vestara custody verify <case_dir> [--trusted-pubkey <pub>]
vestara manifest export <case_dir> <output.json>
vestara manifest verify <manifest.json> [--trusted-pubkey <pub>]
vestara trust add|list|revoke ...
```

For full E01 acquisition, Mode 1 verification, `ewfmount` + SleuthKit, and recovery procedures, see [`docs/e01-operations-guide.md`](../docs/e01-operations-guide.md).

## Running Unit & Privileged Tests

```bash
# On Debian 13 (uses Debian python3-cryptography):
unset VESTARA_ALLOW_TEST_CRYPTO
PYTHONPATH=src python3 -m unittest discover -s tests/unit -p "test_*.py" -v

# Privileged Mode 1 E01 orchestration suite (Debian 13 root/sudo):
sudo PYTHONPATH=src python3 -m unittest discover -s tests/unit -p "test_e01_acquisition_orchestration.py" -v
```
