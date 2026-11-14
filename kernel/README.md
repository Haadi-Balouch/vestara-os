# VESTARA kernel

Debian's 6.12 LTS `linux` source package, recompiled with a documented config
fragment and the Evidence Device Protection patch
([ADR 0002](../docs/adr/0002-kernel-source-debian-6.12.md),
[ADR 0007](../docs/adr/0007-evidence-protection-is-a-software-control.md)).

| Path | Purpose | Status |
|---|---|---|
| `VERSION` | Pinned Debian source version + SHA-256 of the `.dsc` and tarballs | pending (needs the build VM) |
| `config/vestara.fragment` | Only our config changes, each with a comment giving the reason | not started |
| `patches/series` | Patch order | not started |
| `patches/0001-block-evidence-device-protection.patch` | The source patch (GPL-2.0-only) | design pending the interface investigation |
| `scripts/fetch-source.sh` | Download and verify the pinned source | not started |
| `scripts/build-kernel.sh` | Apply fragment + patches, `make bindeb-pkg` | not started |
| `scripts/check-config.sh` | Check that every fragment option survived `olddefconfig` | not started |
| `tests/` | In-VM tests for the patch (shell + small C ioctl/`SG_IO` tester) | not started |

Generated trees (`src/`, `build/`, `out/`) are git-ignored.
