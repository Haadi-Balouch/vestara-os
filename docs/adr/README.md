# Architecture decision records

One short file per decision: context, decision, consequences. A record is
never edited after it is accepted; a later record supersedes it instead.

| # | Decision | Status |
|---|---|---|
| [0001](0001-debian-13-trixie.md) | Debian 13 "trixie" for both the build VM and the ISO | Accepted |
| [0002](0002-kernel-source-debian-6.12.md) | Debian's own 6.12 LTS kernel source, pinned, built with `make bindeb-pkg` | Accepted |
| [0003](0003-monorepo-and-git-sync.md) | One monorepo, synced between Windows and the build VM through a private GitHub repo | Accepted |
| [0004](0004-licensing.md) | GPL-2.0-only for kernel patches, GPL-3.0-or-later for everything else | Accepted |
| [0005](0005-live-and-offline-collection-are-separate.md) | Live-host and offline collection are separate subsystems sharing case, evidence, timeline and reporting | Accepted |
| [0006](0006-debian-packaged-python-dependencies-only.md) | The Python code ships as a .deb that depends only on Debian-packaged libraries | Accepted |
| [0007](0007-evidence-protection-is-a-software-control.md) | Evidence Device Protection is a software control, documented as such; design follows an interface investigation | Accepted |
