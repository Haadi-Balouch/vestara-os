# Comparison with Existing Forensic Distributions

`SPDX-License-Identifier: GPL-3.0-or-later`

This document compares **VESTARA OS** against established forensic Linux live distributions (**CAINE**, **Tsurugi Linux**, and **Kali Linux Forensic Mode**) to clarify what VESTARA borrows, what VESTARA adds at the kernel and workflow layers, and where VESTARA's scope is intentionally narrower.

| Dimension | Kali Linux ("Forensic Mode") | CAINE | Tsurugi Linux | VESTARA OS (`6.12.117-vestara`) |
| :--- | :--- | :--- | :--- | :--- |
| **Base Distribution** | Debian Testing (Rolling) | Ubuntu LTS | Ubuntu LTS | Debian 13 ("trixie") Stable (`6.12.117-1`) |
| **No-Automount / No-Swap Boot Policy** | Yes (`noswap`, no automount) | Yes (`rbfstab` / udev scripts) | Yes (udev write-blocker scripts) | Yes (`noswap`, `swap.target` masked, `99-vestara-evidence-guard.rules`) |
| **Block-Layer Write Protection** | Userspace `blockdev --setro` (reversible by root via `BLKROSET(0)`) | Userspace `blockdev --setro` via udev | Userspace `blockdev --setro` via udev | **Patched Kernel (`0001-block-evidence-device-protection.patch`)**: latches `GD_EVIDENCE_PROTECTED`, rejects root `BLKROSET(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, and fails write `bio`s at `submit_bio_noacct` |
| **Verify-Protection-Before-Acquire Gate** | Manual (examiner runs `dd`/`dc3dd` directly) | GUI wrapper (`Mounter` / `Guymager`) | GUI/CLI menu wrappers | **Mandatory CLI/Engine Gate**: `vestara evidence acquire` inspects `/sys/block/<disk>/vestara_protected` and `/ro` and aborts with exit code `2` if unprotected |
| **Chain-of-Custody & Cryptographic Signing** | External / manual | Text reports (`nbtempo` / `Guymager` `.info`) | Manual | **Built-in SQLite Hash-Linked Journal + Ed25519 Signed Checkpoints** (`RFC 8032`) + offline-verifiable `manifest.json` |
| **Offline vs. Live Triage Separation** | Examiner's responsibility | Primarily offline disk GUI tools | Separate OSINT / DFIR menus | **Enforced in Playbook Schema & Database (`ADR 0005`)**: `OfflineCollector` (mounted root) and `LiveSshCollector` (remote SSH) cannot mix steps; every artefact and timeline event carries `acquisition_mode` (`offline` vs `live`) |
| **Breadth of Pre-installed Tools** | 600+ offensive & forensic packages | Hundreds of GUI/CLI forensic tools | Hundreds of DFIR & OSINT tools | **Focused DFIR Core**: `sleuthkit`, `ewf-tools`, `dc3dd`, `gddrescue`, `yara`, `plaso`/`python3`, and the integrated `vestara` engine |

## Honest Assessment of Trade-Offs

1. **Tool Breadth vs. End-to-End Verifiability:** Mature distributions such as CAINE and Tsurugi ship far larger collections of third-party GUI tools, carvers, and OSINT utilities. VESTARA OS is an academic Operating Systems Lab project (`CLO-2`) focused on **kernel-enforced evidence protection** and **cryptographically verifiable custody/provenance** from acquisition through MITRE ATT&CK correlation and reporting.
2. **Software Write-Blocker vs. Hardware Write-Blocker:** Like Maxim Suhanov's `linux-write-blocker` patch, VESTARA's kernel patch closes the root-level `BLKROSET(0)` reversal hole and blocks destructive block ioctls inside the Linux kernel, but it remains a **software** control inside the host OS and does not replace a physical hardware write blocker.
