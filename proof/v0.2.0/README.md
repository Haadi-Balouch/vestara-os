# VESTARA OS v0.2.0 — Proof of Packaging, Hardened Native Artifacts & Booted Live ISO Verification (Final Rev5 Release)

`SPDX-License-Identifier: GPL-3.0-or-later`

This directory contains the text-only build, packaging, kernel, and booted-ISO verification artefacts for **VESTARA OS v0.2.0** (approved Rev5 source commit `1595a2cadb3b6d3bce05d9783a07ce002cf3ea4f`, patch SHA-256 `7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`), preserving historical proof bundles in [`../v0.1/`](../v0.1/README.md) and [`../v0.1.1/`](../v0.1.1/README.md) as well as prior kernel/Phase 5 evidence.

> **Verification provenance:** All test runs, builds, hash manifests, and booted-ISO logs below were executed by the operator on native Debian 13 (`vestara-build`) and VirtualBox (`vestara-test`). Independent static source review approved Rev5 (`7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`); independent binary/hash reproduction is not claimed here and may be performed directly against the published `.deb`, `.iso`, and [`V020_REV5_THREE_WAY_HASH_MANIFEST.json`](./V020_REV5_THREE_WAY_HASH_MANIFEST.json).

## 1. Final v0.2.0 Release Artefact Digests (Binary Outputs Excluded from Git)

| Artefact | Version | Size | Verified SHA-256 |
| :--- | :--- |---:| :--- |
| `vestara-tools_0.2.0-1_amd64.deb` | `0.2.0-1` (Rev5) | `262,828` B | `78d21d93b9152cae7e7e4bb1bdd02d291e16b34ae0d7eebafd747acb3db13d9b` |
| `vestara-os-0.2.0-custom-amd64.iso` (clean `lb clean --purge`) | `0.2.0` (Rev5) | `373,293,056` B | `f84d28d394ca46b12088496dd94cf5458e2eec405a37d7673886215af1b70824` |
| `linux-image-6.12.117-vestara_6.12.117-1vestara1_amd64.deb` | `6.12.117-1vestara1` | `65,618,372` B | `f45ca3c227731c70a1abaa5437d69ab5d16afe6378c3373d3bc5a3c027d2eab1` |
| `/usr/lib/vestara/libvestara_ewf_shim.so` (post-strip, `0555`, `0:0`) | `0.2.0-1` (`libewf2 20140816-1+b1`) | `30,560` B | `ffbcd399d2eee5735f461c8e9c37de71133496356fca17626d97efc7c21c8328` |
| `/usr/lib/vestara/vestara_ewf_sandbox_launcher` (post-strip, `0555`, `0:0`) | `0.2.0-1` | `30,872` B | `2cb68302080bba0bad468b8e9bf20ad3d08d69a40d5778cf43a55e95d4f1ba6f` |

## 2. Text-Only Proof Bundle Inventory

| File | Description | SHA-256 |
| :--- | :--- | :--- |
| [`0001-block-evidence-device-protection.patch`](./0001-block-evidence-device-protection.patch) | Historical Phase 5 custom kernel Evidence Device Protection patch snapshot (current accepted F2 kernel patch lives under `kernel/patches/`) | `f5e260a627c0cfaf57add16a9cfbbd7938df1e802962fd12958e19fdba5172ba` |
| [`RELEASE_NOTES_v0.2.0.md`](./RELEASE_NOTES_v0.2.0.md) | Official VESTARA OS v0.2.0 release notes (scope, validation summary, limitations, artifact checksums) | `44983bd2ddde3fc070a85d040aae67816fb5d2a05ce85e844a733c0f1b9963cd` |
| [`V020_REV5_BOOTED_ISO_DOCTOR.json`](./V020_REV5_BOOTED_ISO_DOCTOR.json) | Full raw `vestara doctor` JSON captured on booted Rev5 Live ISO (`healthy: true`, `native_launcher_status.ok: true`, `native_shim_status.ok: true`) | `348486981c153702d5f573281fdefd9fdb4a027231d435bd1602f6018c768bfd` |
| [`V020_REV5_INTEGRATION_PACKAGING_VALIDATION_REPORT.md`](./V020_REV5_INTEGRATION_PACKAGING_VALIDATION_REPORT.md) | Final Rev5 integration, packaging, privileged test, and booted-ISO validation report | `7e14d5ffa9f5db7879ec6ca08127633f6256bc2be226b028814dac35fe9e2321` |
| [`V020_REV5_THREE_WAY_HASH_MANIFEST.json`](./V020_REV5_THREE_WAY_HASH_MANIFEST.json) | Complete machine-readable 3-way SHA-256 manifest (`54/54` packaged files + `2/2` native ELFs across Source == `.deb` == Booted ISO, `0` mismatches) | `ce152e7460ac3d51126e3ec318b70a183aaa47ba9b9f5c848c665fe3380f88ec` |
| [`VERSION`](./VERSION) | Pinned Debian 13 (`6.12.117-1`) upstream kernel source hashes | `797a55891083ea804167c04a6dcfcb618b89a41b038c065735dcfd7a964370c4` |
| [`config-6.12.117-vestara`](./config-6.12.117-vestara) | Full resolved kernel `.config` used to compile `6.12.117-vestara` | `4c50704cb7d197c032e4defe5f338e921995f609774873089b2ac554ba42b942` |
| [`dmesg-vestara.txt`](./dmesg-vestara.txt) | Kernel ring-buffer audit trail (`VESTARA-EVIDENCE-PROTECT`) | `bfe5ed56b90981b11cdd1367baac283a11fb7e8bf880dc80c4e5911b26ee3f7e` |
| [`doctor_01_before_protect.json`](./doctor_01_before_protect.json) | Consecutive single-boot proof snapshot 1: `vestara doctor` BEFORE `vestara evidence protect /dev/sdb` (`ro: false`, `vestara_protected: false`) | `5bf15dc07f1a860769cba54380b460068b2bdcdb82cd4f500fcfbfe62269aa32` |
| [`doctor_02_after_protect.json`](./doctor_02_after_protect.json) | Consecutive single-boot proof snapshot 2: `vestara doctor` IMMEDIATELY AFTER `vestara evidence protect /dev/sdb` (`ro: true`, `vestara_protected: true`) | `9ef6831872b82993930f03f3b94fea5665c4ce6a19d9a24f5f0af0de36013b75` |
| [`doctor_03_after_release_attempt.json`](./doctor_03_after_release_attempt.json) | Consecutive single-boot proof snapshot 3: `vestara doctor` AFTER release/unlock attempts (`ro: true`, `vestara_protected: true`, latch retained) | `79e1945c0cb87684be04a8432e3cb835c8d96a03897f7fcbe45fdc4fef867f0e` |
| [`iso-e01-t06-transcript.txt`](./iso-e01-t06-transcript.txt) | Preserved Phase 5 booted Live ISO verification transcript (`P5-ISO-2` through `P5-ISO-7`) | `7517b3fe9ea3b3fa5a378e71de2959805b731fdb54c86a9e3009216568bfec2e` |
| [`iso.sha256`](./iso.sha256) | SHA-256 digest of final Rev5 hybrid Live ISO `vestara-os-0.2.0-custom-amd64.iso` | `625135206406481aa0d6f1eb39c73b13692b26cc2818736591faf3ad586ce55b` |
| [`iso_rev5_f2_doctor_proof.log`](./iso_rev5_f2_doctor_proof.log) | Verbatim single-boot consecutive F2 protection + `vestara doctor` + latch-retention transcript | `5313c4c05cd2b4988a493e0baa4f615c7c2f37a5aec6edcb5a7e14d894c11cb3` |
| [`iso_rev5_validate.log`](./iso_rev5_validate.log) | Complete verbatim Rev5 booted Live ISO E2E validation transcript (F2, E01, RAW, F8, F9, F6 `SIGKILL`, Rev5 workstation auth) | `a13e362364f8e04df40c2737cb1ebcbc213fd87ead0bbb9def3c039ff79453ca` |
| [`kernel-debs.sha256`](./kernel-debs.sha256) | SHA-256 digests of compiled `linux-image`, `linux-headers`, and `linux-libc-dev` `.deb` packages | `722b762668437f79650db63fa7353d3bd5c72b8d814c88aac11ca4ce5aeccf58` |
| [`kernel-test-output.txt`](./kernel-test-output.txt) | Preserved transcript of `sudo make kernel-test` (`28/28` root bypass & passthrough rejection checks) | `f52fd954e6a80a663a45c0d554fff19c17f6a5e17dedaf1a14b37a80cf10b0a0` |
| [`native-artifacts.json`](./native-artifacts.json) | Post-strip ELF gate metadata & SHA-256 integrity reference extracted from final Rev5 `vestara-tools_0.2.0-1_amd64.deb` | `a7fb823bd26db0b36fc74417858d66c4b36af36ccdbe4b7945a49b938ca9c605` |
| [`proc-version.txt`](./proc-version.txt) | Booted custom kernel `/proc/version` string | `26193a441053a7849fbc490d7b0816ffeeaae06770528a769ef6fb11b33440a5` |
| [`rev5_f6_sigkill.log`](./rev5_f6_sigkill.log) | Verbatim live F6 parent-`SIGKILL` proof against freshly rebuilt Rev5 `.deb` launcher (`ELAPSED_MS=2.08`, `ORPHAN_WORKERS=[]`) | `94de596905350ce6a828cebe9ae0cdece15ec8befc885694e0bc8805a33e97da` |
| [`rev5_iso_gates.log`](./rev5_iso_gates.log) | All 7 post-chroot / pre-SquashFS ISO security gates passing on final Rev5 Live ISO build | `21a4a442eca40e8cc8da8826e62e6a232fa3faf5e88af8db64f4869d238538ab` |
| [`uname-a.txt`](./uname-a.txt) | Booted custom kernel `uname -a` string (`Linux vestara 6.12.117-vestara`) | `58594d0c401e417b80fb00d0ed432699cd1f5053c4104287886c118b0eb80b94` |
| [`vestara-os-0.2.0-custom-amd64.packages`](./vestara-os-0.2.0-custom-amd64.packages) | Complete Debian package manifest installed inside final Rev5 `v0.2.0` Live ISO | `0879f15d8bf33f0ffde98d3545b4c3c48178323684961e4f006893e67f041059` |
| [`vestara-tools-deb.sha256`](./vestara-tools-deb.sha256) | SHA-256 digest of final Rev5 `vestara-tools_0.2.0-1_amd64.deb` | `60a0acc2186904418f6675da040fd68d5a34df191deb463aa734b905ea4e5593` |
| [`vestara.fragment`](./vestara.fragment) | Kernel `.config` customization fragment (`LOCALVERSION=-vestara`, `SECURITY_LOCKDOWN_LSM`, `MODULE_SIG_FORCE`) | `a0f841525549d9ba3562d7ffb42d7b1bb4f964dfd84e59fd0fc9088a81f123b0` |
| [`SHA256SUMS.txt`](./SHA256SUMS.txt) | Consolidated SHA-256 manifest of every file in `proof/v0.2.0/` | Verified via `sha256sum -c SHA256SUMS.txt` |

## 3. Epistemic Scope Reminder

- VESTARA's kernel Evidence Device Protection (`F2`) is a software control inside the running kernel, **not** a certified hardware write blocker; global autoprotect is off by default (`kernel_autoprotect_enabled: null`) and explicit per-device locking latches read-only until reboot.
- `/usr/share/vestara/native-artifacts.json` is an integrity reference (`INTEGRITY_REFERENCE_NOT_INDEPENDENT_TRUST_ANCHOR`), not an independent cryptographic trust anchor.
- E01 verification confirms that stored E01 segments faithfully reconstruct the acquired logical stream recorded at acquisition time; it does not prove that the original physical source device remained unmodified prior to acquisition.
