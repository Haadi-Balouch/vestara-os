# 0006. Ship Python code as a .deb with Debian-packaged dependencies only

- Status: Accepted
- Date: 2026-11-14

## Context

Running `pip install` while building the ISO would pull unpinned packages from
PyPI. That would make the ISO harder to reproduce and harder to audit.

## Decision

- All original Python code lives in one package, `vestara`, and is shipped
  in the ISO as a `vestara-tools` `.deb` (see `packaging/debian/`).
- Runtime dependencies are limited to libraries packaged in Debian 13
  (for example `python3-cryptography`, `python3-yaml`, `python3-fastapi`,
  `python3-uvicorn`, `python3-jinja2`). Their versions are fixed by the
  snapshot.debian.org date.
- Minimum Python version: 3.11. trixie ships 3.13, and the developer
  machine has 3.12 for running unit tests on Windows.
- A virtualenv with pip is allowed for **development and unit tests only**.

## Consequences

Before adding a new dependency, check that Debian 13 packages it. If it
doesn't, we write the code ourselves or don't add the feature.
