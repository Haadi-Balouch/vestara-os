# 0003. One monorepo, synced through a private GitHub repo

- Status: Accepted
- Date: 2026-11-14

## Context

Code is edited on Windows (`D:\CODING\Operating Systems\Vestara OS`) and
built inside a Debian VirtualBox VM. Building from a VirtualBox shared
folder fails or produces broken output: shared folders lack Linux
permissions, ownership and reliable symlinks, which `live-build` and kernel
builds need. Syncing a `.git` folder through OneDrive can corrupt it, which
is why the workspace was moved off OneDrive.

## Decision

- One repository holds everything (kernel, live-build, Python, docs, proof),
  so one clone plus one tag reproduces a release.
- A **private GitHub repository** is the single remote. Windows pushes,
  the build VM clones into its own ext4 filesystem (`~/vestara`) and pulls.
- Generated artefacts (kernel tree, `.deb`s, chroot, ISOs) are git-ignored.
  Only small text proof plus hashes are committed under `proof/`.
- `.gitattributes` forces LF line endings so scripts written on Windows run
  on Linux.

## Consequences

- The build VM needs an SSH key registered with GitHub (a per-repo deploy
  key is enough).
- Build logs or proof files produced in the VM come back either by
  committing them in the VM and pushing, or by `scp` to Windows.
