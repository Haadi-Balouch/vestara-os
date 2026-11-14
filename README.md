# VESTARA OS

A customised, recompiled Debian GNU/Linux live distribution for Digital
Forensics and Incident Response (DFIR), built for a university Operating
Systems Lab (CLO-2: *design and develop a customised, recompiled version of
an open-source operating system*).

> [!IMPORTANT]
> **Status: milestone 0, repository skeleton.** Nothing in here builds or
> boots yet. This README describes the target, not the current state.

## What makes it more than "Debian with forensic tools"

| Component | What it is | Where |
|---|---|---|
| Custom kernel | Debian's 6.12 LTS kernel source, recompiled with a documented config fragment | [`kernel/`](kernel/) |
| Evidence Device Protection | Small kernel patch: devices designated as evidence cannot be switched back to read-write for the session, and every attempt is logged | [`kernel/patches/`](kernel/patches/) |
| Live ISO | Debian Live Build, SquashFS + OverlayFS, no automount, VESTARA branding | [`live-build/`](live-build/) |
| Evidence Engine | Device identification, verify-protection-or-abort, acquisition, SHA-256 verification, hash-linked chain-of-custody journal with signed checkpoints | [`vestara/src/vestara/evidence/`](vestara/src/vestara/evidence/) |
| Investigation Orchestrator | YAML playbooks: offline disk-image analysis and live-host response over SSH, kept architecturally separate | [`vestara/src/vestara/orchestrator/`](vestara/src/vestara/orchestrator/) |
| Correlation Engine | Normalised timeline, rule-based correlation with provenance | [`vestara/src/vestara/correlation/`](vestara/src/vestara/correlation/) |
| Reporting and dashboard | HTML/PDF report, verifiable export package, local-only web dashboard | [`vestara/src/vestara/reporting/`](vestara/src/vestara/reporting/) |

## Honest limitations

VESTARA's write protection is a **software control inside a kernel we
build**. It is **not** a validated or certified hardware write blocker, and
nothing in this project claims legal admissibility of evidence. See
[`docs/limitations.md`](docs/limitations.md).

## Repository layout

```text
docs/          design docs, decision records (docs/adr/), limitations, demo script
kernel/        pinned kernel source version, config fragment, patches, build scripts, tests
live-build/    Debian Live Build configuration for the ISO
vestara/       the Python package (all original userspace code) and its tests
packaging/     Debian packaging for the vestara-tools .deb
testdata/      scripts that generate synthetic test disks (no real data is ever committed)
tools/         developer helpers (build VM bootstrap, proof collection)
proof/         committed proof of OS customisation, one folder per release tag
```

## Building

All builds run inside a **Debian 13 "trixie" build VM**, never on Windows and
never from a VirtualBox shared folder. Setup:
[`docs/build-environment.md`](docs/build-environment.md).

```sh
make help      # list targets
make test      # Python unit tests
make kernel    # (not implemented yet) fetch, verify, patch and build the kernel .debs
make iso       # (not implemented yet) build the live ISO
make proof     # (not implemented yet) collect proof-of-customisation artefacts
```

## Licence

Kernel patches: GPL-2.0-only. Everything else: GPL-3.0-or-later. See
[`LICENSE`](LICENSE).
