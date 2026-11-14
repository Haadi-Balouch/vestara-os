# vestara (Python package)

All original userspace code of VESTARA OS. Installed in the ISO as the
`vestara-tools` Debian package. Its runtime dependencies are Debian packages
only ([ADR 0006](../docs/adr/0006-debian-packaged-python-dependencies-only.md)).

```text
src/vestara/
  common/        config, structured logging, time normalisation, hashing
  case/          SQLite case model shared by everything
  evidence/      Evidence Engine
  orchestrator/  playbooks, runner, collectors/offline, collectors/live_ssh
  correlation/   event schema, parsers, rules, provenance
  reporting/     report and export package builder + verifier
  dashboard/     local-only web dashboard
  cli/           the `vestara` command
tests/
  unit/          pure Python; runs on Windows and Linux
  integration/   needs Linux/root/loop devices; runs in the VM
```

Run the unit tests from the repository root with `make test`, or:

```sh
cd vestara
PYTHONPATH=src python3 -m pytest -q tests/unit
```
