# Proof of OS customisation

One folder per release tag (`v0.1/`, `v0.2/`, …). Each holds small text
artefacts that show the OS was really recompiled and customised. The files
are collected by `make proof` inside the build/test VMs:

- the final kernel `.config` and a diff against Debian's stock config
- the applied patches and `kernel/VERSION` (source version + hashes)
- `uname -a`, `/proc/version` and `dmesg` from the booted ISO, showing the
  `-vestara` kernel and the Evidence Device Protection log lines
- the package manifest of the ISO and the snapshot.debian.org date
- the SHA-256 of the ISO and of the kernel `.deb`s
- excerpts from the kernel and live-build build logs

Large binaries (ISOs, `.deb`s) are **not** committed. Only their hashes are.
