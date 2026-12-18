# VESTARA OS v0.3.0 — Graphical Live Workstation Proof Bundle

`SPDX-License-Identifier: GPL-3.0-or-later`

Text-only build, packaging, regression, automount-prevention, resource, and booted graphical ISO verification artefacts for **VESTARA OS v0.3.0** (preserving immutable [`../v0.1/`](../v0.1/README.md), [`../v0.1.1/`](../v0.1.1/README.md), and [`../v0.2.0/`](../v0.2.0/README.md)).

> **Verification provenance:** All logs, digests, and booted-ISO measurements below were executed by the engineering agent on native Debian 13 (`vestara-build`) and VirtualBox (`vestara-test`). No private keys, authentication tokens, or secrets are stored in this directory.

## 1. Release Artefact Digests (Binary Outputs Excluded from Git)

| Artefact | Version | Size | SHA-256 |
| :--- | :--- |---:| :--- |
| `vestara-tools_0.3.0-1_amd64.deb` | `0.3.0-1` | `268,068` B | `b89b06fa0c2a88aea3a06acef1f493588cc5b4def36a00f2e1a60168eb17ef39` |
| `vestara-os-0.3.0-custom-amd64.iso` | `0.3.0` | `606,076,928` B | `bb48f5d4f63213371ca4b0a5cb93cd0a3b57d9d8fe82b34c74437a927677e8ee` |

## 2. Proof Bundle Inventory

| File | SHA-256 |
| :--- | :--- |
| [`RELEASE_NOTES_v0.3.0.md`](./RELEASE_NOTES_v0.3.0.md) | `d9ec5dfb72eea84d7e6650dafa89b6ced4099c1871944e8dc80d301b6b6cb818` |
| [`iso.sha256`](./iso.sha256) | `a8b4f2665fedab3515354d612558ccbc9f901edd1f3a0cebf46550b0fe5fa1ea` |
| [`iso_v030_doctor.json`](./iso_v030_doctor.json) | `f6adc8d5fa2324908c5ad55583bc52d912529d798956161be20ee5037e5b03a0` |
| [`iso_v030_validate.log`](./iso_v030_validate.log) | `e3df7d8497a1d63d4b8b634407c72280960e4bf802a1d1d026af31fa44908c13` |
| [`native-artifacts.json`](./native-artifacts.json) | `5d59042b79e1eff65b3dd5b13bb87b20ab593bd114619c58bc6adb4528fdd8b2` |
| [`v030_f6_sigkill.log`](./v030_f6_sigkill.log) | `7e829db85a98faab112d2716c6a68d97f7e984b2c9c36189eedfc9d8382d9a2b` |
| [`v030_iso_gates.log`](./v030_iso_gates.log) | `51217cfc3cec0a98e065a11e7a00a541ac0bd27af25672fb56c8df0b2b002c12` |
| [`v030_priv_e01.log`](./v030_priv_e01.log) | `7e7a0c751986db4147af0bb9843b4ac8aa2dfe62f5318498c0e9f5e01ab51b29` |
| [`v030_priv_e01_vestara_kernel.log`](./v030_priv_e01_vestara_kernel.log) | `e598650a71163f3ad0cd682c9f458180edb10c81cd3c1cbab9b3933cc95a87a4` |
| [`v030_priv_f4.log`](./v030_priv_f4.log) | `69a4968db341da0976cf9a221f0a103ca4043acddf42c63aac0a113f61d69ddc` |
| [`v030_priv_f4_mode1_gui_vestara_kernel.log`](./v030_priv_f4_mode1_gui_vestara_kernel.log) | `989aec003d86c8e6e57716020a90312f73ea058991b23961422db1e4a014e90e` |
| [`v030_priv_gui.log`](./v030_priv_gui.log) | `b377d27e49a56313cad1703de38ea13c3d7f046136464c3597dae8b7510eb78a` |
| [`v030_priv_mode1.log`](./v030_priv_mode1.log) | `42748826098502e843433330fc7d4972f3d72c508c15823a72a86e850d21cb43` |
| [`v030_unpriv_test.log`](./v030_unpriv_test.log) | `a10abee386b0c7f4dcc13580cfbea43443b4327a7070ff5c1ae8e0e169011c96` |
| [`vestara-os-0.3.0-custom-amd64.packages`](./vestara-os-0.3.0-custom-amd64.packages) | `c60710105c41ac70269640fbab2227e90242d87599196f438b47b521efd56a6e` |
| [`vestara-tools-deb.sha256`](./vestara-tools-deb.sha256) | `e14ad89aeffd5f6be748f629efabfdd5fcbf66fcf278a9bace6f51b9f89b6804` |
| [`SHA256SUMS.txt`](./SHA256SUMS.txt) | Verified via `sha256sum -c SHA256SUMS.txt` |
