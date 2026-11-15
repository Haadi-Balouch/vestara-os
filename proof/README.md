# Proof of OS Customization (CLO-2)

`SPDX-License-Identifier: GPL-3.0-or-later`

Each release subdirectory (`v0.1/`, …) stores the verifiable build, kernel, and runtime artefacts collected by `make proof` (`tools/collect-proof.sh`) inside the Debian 13 build/test VM. Large binary images (`.iso`, `.deb`) are git-ignored; their cryptographic SHA-256 digests, configuration files, patches, package manifests, and kernel test logs are committed here.

## Available Proof Bundles

- **[`v0.1/`](v0.1/README.md)** — Verified build and runtime proof for **VESTARA OS v0.1.0** (`Linux vestara 6.12.117-vestara #1vestara1`, ISO SHA-256 `2378d77482108723194ca5eda43cdea64fb10515ab11bee853b4302722c3a5bb`), including:
  - [`v0.1/0001-block-evidence-device-protection.patch`](v0.1/0001-block-evidence-device-protection.patch)
  - [`v0.1/config-6.12.117-vestara`](v0.1/config-6.12.117-vestara) & [`v0.1/vestara.fragment`](v0.1/vestara.fragment)
  - [`v0.1/kernel-test-output.txt`](v0.1/kernel-test-output.txt) & [`v0.1/dmesg-vestara.txt`](v0.1/dmesg-vestara.txt)
  - [`v0.1/kernel-debs.sha256`](v0.1/kernel-debs.sha256) & [`v0.1/iso.sha256`](v0.1/iso.sha256)
  - [`v0.1/sample-case-report/report.html`](v0.1/sample-case-report/report.html) & Ed25519-signed [`manifest.json`](v0.1/sample-case-report/manifest.json)
