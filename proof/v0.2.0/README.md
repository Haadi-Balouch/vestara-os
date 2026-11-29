# VESTARA OS v0.2.0 — Proof of Packaging, Hardened Native Artifacts & Booted Live ISO Verification

`SPDX-License-Identifier: GPL-3.0-or-later`

This directory contains the text-only build, packaging, kernel, and booted-ISO verification artefacts for **VESTARA OS v0.2.0** (`develop/0.2.0`), preserving the immutable historical proof bundles in [`../v0.1/`](../v0.1/README.md) and [`../v0.1.1/`](../v0.1.1/README.md).

> **Note on verification provenance:** All artefacts below were generated and captured directly on the Debian 13 (`trixie`, `6.12.117-vestara`) build VM (`vestara-build`) and the booted Live ISO VirtualBox VM (`vestara-test`), and are reported as agent/VM-executed verification evidence (not independently reproduced by the reviewer).

## 1. Release Artefact Digests (Binary Outputs Excluded from Git)

| Artefact | Version | Verified SHA-256 |
| :--- | :--- | :--- |
| `vestara-tools_0.2.0-1_amd64.deb` (bit-for-bit reproducible x2) | `0.2.0-1` | `43487c6fd82a095d59805db9a583a2d5f1874bbf7b15491ea0cf6eefc982b0d5` |
| `vestara-os-0.2.0-custom-amd64.iso` (clean `lb clean --purge`) | `0.2.0` | `bc4ff6c5afde55901df5caf7ec70f870c3f9ba050b8d08c19ae88594b68871b2` |
| `linux-image-6.12.117-vestara_6.12.117-1vestara1_amd64.deb` | `6.12.117-1vestara1` | `f45ca3c227731c70a1abaa5437d69ab5d16afe6378c3373d3bc5a3c027d2eab1` |
| `/usr/lib/vestara/libvestara_ewf_shim.so` (post-strip, `0555`, `0:0`) | `0.2.0-1` (`libewf2 20140816-1+b1`) | `242451c8ba939994534ca33bcb477d9a6aee6180e9453885f393faa16425e2c8` |
| `/usr/lib/vestara/vestara_ewf_sandbox_launcher` (post-strip, `0555`, `0:0`) | `0.2.0-1` | `5f3a04bf6f5f0baa58138b8a9d69db98627ed212d854b8ee59e37f279ebe0658` |

## 2. Text-Only Proof Bundle Inventory

| File | Description | SHA-256 |
| :--- | :--- | :--- |
| [`VERSION`](./VERSION) | Pinned Debian 13 (`6.12.117-1`) upstream kernel source hashes | `797a55891083ea804167c04a6dcfcb618b89a41b038c065735dcfd7a964370c4` |
| [`0001-block-evidence-device-protection.patch`](./0001-block-evidence-device-protection.patch) | Frozen 6-file custom kernel Evidence Device Protection patch | `f5e260a627c0cfaf57add16a9cfbbd7938df1e802962fd12958e19fdba5172ba` |
| [`vestara.fragment`](./vestara.fragment) | Kernel `.config` customization fragment (`LOCALVERSION=-vestara`, `SECURITY_LOCKDOWN_LSM`, `MODULE_SIG_FORCE`) | `a0f841525549d9ba3562d7ffb42d7b1bb4f964dfd84e59fd0fc9088a81f123b0` |
| [`config-6.12.117-vestara`](./config-6.12.117-vestara) | Full resolved kernel `.config` used to compile `6.12.117-vestara` | `4c50704cb7d197c032e4defe5f338e921995f609774873089b2ac554ba42b942` |
| [`kernel-debs.sha256`](./kernel-debs.sha256) | SHA-256 digests of compiled `linux-image`, `linux-headers`, and `linux-libc-dev` `.deb` packages | `722b762668437f79650db63fa7353d3bd5c72b8d814c88aac11ca4ce5aeccf58` |
| [`vestara-tools-deb.sha256`](./vestara-tools-deb.sha256) | SHA-256 digest of reproducible `vestara-tools_0.2.0-1_amd64.deb` | `75efb2de49ff3226e0e7478672dff4ddca3876a8a8f3c07ff13154908fa53a0d` |
| [`native-artifacts.json`](./native-artifacts.json) | Post-strip ELF gate metadata & SHA-256 integrity reference (`INTEGRITY_REFERENCE_NOT_INDEPENDENT_TRUST_ANCHOR`) | `a954ce0b802ff2a1d8f93bb0fadd695683a0cc26a220e8fb0c9662f3c5474114` |
| [`iso.sha256`](./iso.sha256) | SHA-256 digest of bootable hybrid Live ISO `vestara-os-0.2.0-custom-amd64.iso` | `e8eaa721c4f5d530423aacafcb04966c87c28c0553a8565856f6eab0138cae29` |
| [`vestara-os-0.2.0-custom-amd64.packages`](./vestara-os-0.2.0-custom-amd64.packages) | Complete Debian package manifest installed inside the `v0.2.0` Live ISO (`vestara-tools 0.2.0-1`, `libewf2 20140816-1+b1`, `user-setup 1.107`, zero compilers/`libewf-dev`) | `0d31eba6b7b9a51d3e9aa8a1d73541b687c8aeacc4777db63bf5394e44078c67` |
| [`uname-a.txt`](./uname-a.txt) & [`proc-version.txt`](./proc-version.txt) | Booted custom kernel version string (`Linux vestara 6.12.117-vestara #1vestara1 SMP PREEMPT_DYNAMIC`) | `58594d0c401e417b80fb00d0ed432699cd1f5053c4104287886c118b0eb80b94` / `26193a441053a7849fbc490d7b0816ffeeaae06770528a769ef6fb11b33440a5` |
| [`kernel-test-output.txt`](./kernel-test-output.txt) | Full transcript of `sudo make kernel-test` (`28/28` root bypass & passthrough rejection checks on `/dev/loop0` and `/dev/loop0p1`) | `f52fd954e6a80a663a45c0d554fff19c17f6a5e17dedaf1a14b37a80cf10b0a0` |
| [`dmesg-vestara.txt`](./dmesg-vestara.txt) | Kernel ring-buffer audit trail (`VESTARA-EVIDENCE-PROTECT`) | `bfe5ed56b90981b11cdd1367baac283a11fb7e8bf880dc80c4e5911b26ee3f7e` |
| [`iso-e01-t06-transcript.txt`](./iso-e01-t06-transcript.txt) | Full verbatim booted Live ISO verification transcript covering `P5-ISO-2`, `P5-ISO-3`, `P5-ISO-4` (`4a`–`4f`), `P5-ISO-5`, `P5-ISO-6a`–`6d`, `P5-ISO-7`, and Live ISO regression workflows | `7517b3fe9ea3b3fa5a378e71de2959805b731fdb54c86a9e3009216568bfec2e` |
| [`SHA256SUMS.txt`](./SHA256SUMS.txt) | Consolidated SHA-256 manifest of every file in `proof/v0.2.0/` | Verified via `sha256sum -c SHA256SUMS.txt` |

## 3. Epistemic Scope Reminder

`P5-ISO-4` and `P5-ISO-5` verify the isolated verification environment during E01 parsing and confirm that stored E01 segments faithfully reconstruct the acquired logical stream recorded at acquisition time. They do **not** prove that the original physical source device remained unmodified throughout acquisition, nor does software kernel write-protection substitute for a certified hardware write blocker.
