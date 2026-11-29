#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Clean, offline, reproducible Debian binary package builder for vestara-tools.
# Implements Stages 1-4 of the Phase 5 Native Artifact Lifecycle Contract and
# publishes out/vestara-tools_<ver>_amd64.deb (+ .sha256) atomically.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/out"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

# ---- Pre-flight host checks --------------------------------------------------
[[ "$(uname -s)" == "Linux" ]] || die "build-deb.sh must run on Linux (Debian 13 amd64)"
[[ "$(dpkg --print-architecture)" == "amd64" ]] || die "expected amd64 architecture"

for tool in dpkg-buildpackage dpkg-deb dpkg-parsechangelog dpkg-query gcc readelf nm ldd python3 flock; do
    command -v "${tool}" >/dev/null 2>&1 || die "required build tool missing: ${tool}"
done

DEB_VER="$(dpkg-parsechangelog -l "${REPO_ROOT}/packaging/debian/changelog" -S Version)"
UPSTREAM_VER="${DEB_VER%%-*}"
PY_VER="$(PYTHONPATH="${REPO_ROOT}/vestara/src" python3 -S -c 'import vestara; print(vestara.__version__)')"

if [[ "${PY_VER}" != "${UPSTREAM_VER}" ]]; then
    die "version mismatch: vestara.__version__='${PY_VER}' != changelog upstream '${UPSTREAM_VER}' (${DEB_VER})"
fi

CHANGELOG_EPOCH="$(dpkg-parsechangelog -l "${REPO_ROOT}/packaging/debian/changelog" -S Timestamp)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-${CHANGELOG_EPOCH}}"
export TZ=UTC
export LC_ALL=C.UTF-8

mkdir -p "${OUT_DIR}"

LOCK_FILE="${TMPDIR:-/tmp}/.vestara-deb-build.lock"
exec 9>"${LOCK_FILE}"
flock -x 9

# Deterministic staging path (protected by exclusive flock) ensures reproducible
# build paths across consecutive clean rebuilds with identical SOURCE_DATE_EPOCH.
BUILD_BASE="${TMPDIR:-/tmp}/vestara-deb-build-${DEB_VER}"
SRC_DIR="${BUILD_BASE}/vestara-tools-${UPSTREAM_VER}"
VERIFY_DIR="${BUILD_BASE}/verify-extract"
DEB_BASENAME="vestara-tools_${DEB_VER}_amd64.deb"
TMP_DEB="${OUT_DIR}/.${DEB_BASENAME}.tmp.$$"

cleanup() {
    rm -rf "${BUILD_BASE}"
    rm -f "${TMP_DEB}"
}
trap cleanup EXIT

rm -rf "${BUILD_BASE}"
mkdir -p "${SRC_DIR}/vestara/src" "${SRC_DIR}/docs" "${VERIFY_DIR}"

echo "==> Staging clean source allowlist for vestara-tools ${DEB_VER} (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
cp -a "${REPO_ROOT}/packaging/debian" "${SRC_DIR}/debian"
cp -a "${REPO_ROOT}/vestara/src/vestara" "${SRC_DIR}/vestara/src/vestara"
cp -a "${REPO_ROOT}/vestara/playbooks" "${SRC_DIR}/vestara/playbooks"
cp -a "${REPO_ROOT}/vestara/rules" "${SRC_DIR}/vestara/rules"
cp -a "${REPO_ROOT}/testdata" "${SRC_DIR}/testdata"
cp -a "${REPO_ROOT}/docs/limitations.md" "${SRC_DIR}/docs/limitations.md"
cp -a "${REPO_ROOT}/docs/e01-operations-guide.md" "${SRC_DIR}/docs/e01-operations-guide.md"
cp -a "${REPO_ROOT}/LICENSE" "${SRC_DIR}/LICENSE"
cp -a "${REPO_ROOT}/LICENSES" "${SRC_DIR}/LICENSES"

# Strip any pre-existing bytecode caches from staged tree and ensure executable deb scripts.
find "${SRC_DIR}" -type d -name __pycache__ -prune -exec rm -rf {} +
find "${SRC_DIR}" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete
chmod 0755 "${SRC_DIR}/debian/rules" "${SRC_DIR}/debian/postinst" "${SRC_DIR}/debian/prerm"

# Normalize timestamps inside staging directory to SOURCE_DATE_EPOCH for determinism.
find "${SRC_DIR}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

echo "==> Building ${DEB_BASENAME} offline via dpkg-buildpackage"
(
    cd "${SRC_DIR}"
    dpkg-buildpackage -us -uc -b --no-pre-clean
)

BUILT_DEB="${BUILD_BASE}/${DEB_BASENAME}"
[[ -f "${BUILT_DEB}" ]] || die "expected package not produced: ${BUILT_DEB}"

cp -f "${BUILT_DEB}" "${TMP_DEB}"

echo "==> Running Stage 4 .deb archive verification gate on ${DEB_BASENAME}"
dpkg-deb -x "${TMP_DEB}" "${VERIFY_DIR}"

PYTHONPATH="${REPO_ROOT}/vestara/src" python3 -S - "${TMP_DEB}" "${VERIFY_DIR}" "${DEB_VER}" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys

from vestara.evidence._native.build_sandbox_launcher import verify_compiled_launcher
from vestara.evidence._native.build_shim import verify_compiled_shim

deb_path = pathlib.Path(sys.argv[1])
extract_dir = pathlib.Path(sys.argv[2])
expected_ver = sys.argv[3]

# 1. Inspect control metadata (dpkg-deb -I)
info = subprocess.check_output(["dpkg-deb", "-I", str(deb_path)], text=True)
if f"Package: vestara-tools" not in info:
    raise SystemExit("Stage 4 FAIL: Package name mismatch in dpkg-deb -I")
if f"Version: {expected_ver}" not in info:
    raise SystemExit(f"Stage 4 FAIL: Version {expected_ver} missing in dpkg-deb -I")
if "Architecture: amd64" not in info:
    raise SystemExit("Stage 4 FAIL: Architecture amd64 missing in dpkg-deb -I")

depends_line = ""
for ln in info.splitlines():
    if ln.startswith(" Depends:"):
        depends_line = ln.split(":", 1)[1]
        break
if not depends_line:
    raise SystemExit("Stage 4 FAIL: Missing Depends field in dpkg-deb -I")

for req_dep in (
    "python3",
    "python3-cryptography",
    "python3-yaml",
    "libewf2",
    "ewf-tools",
    "fuse3",
    "openssh-client",
):
    if not re.search(rf"\b{re.escape(req_dep)}\b", depends_line):
        raise SystemExit(f"Stage 4 FAIL: Required runtime Depends missing: {req_dep!r} in {depends_line!r}")

for forbidden_dep in ("libewf-dev", "python3-rich", "python3-jinja2", "gcc", "libc6-dev", "make"):
    if re.search(rf"\b{re.escape(forbidden_dep)}\b", info):
        raise SystemExit(f"Stage 4 FAIL: Forbidden package referenced in control metadata: {forbidden_dep!r}")

# 2. Inspect archive listing (dpkg-deb -c) for ownership, permissions, and zero symlinks
listing = subprocess.check_output(["dpkg-deb", "-c", str(deb_path)], text=True)
checked_paths = {}
for raw in listing.splitlines():
    parts = raw.split(None, 5)
    if len(parts) < 6:
        continue
    perms, owner_group, _size, _date, _time, rel_path = parts
    if owner_group != "root/root":
        raise SystemExit(f"Stage 4 FAIL: Non-root ownership {owner_group!r} on {rel_path!r}")
    checked_paths[rel_path] = perms
    if rel_path.startswith("./usr/share/vestara/python/"):
        if perms.startswith("l"):
            raise SystemExit(f"Stage 4 FAIL: Symlink archived in private Python tree: {rel_path!r}")
        if rel_path.endswith((".c", ".pyc", ".pyo")) or "/__pycache__/" in rel_path:
            raise SystemExit(f"Stage 4 FAIL: Forbidden source/bytecode archived in private Python tree: {rel_path!r}")

for bin_rel in (
    "./usr/lib/vestara/libvestara_ewf_shim.so",
    "./usr/lib/vestara/vestara_ewf_sandbox_launcher",
):
    actual_perms = checked_paths.get(bin_rel)
    if actual_perms != "-r-xr-xr-x":
        raise SystemExit(f"Stage 4 FAIL: Expected -r-xr-xr-x on {bin_rel}, got {actual_perms!r}")

if checked_paths.get("./usr/bin/vestara") != "-rwxr-xr-x":
    raise SystemExit(f"Stage 4 FAIL: Expected -rwxr-xr-x on ./usr/bin/vestara, got {checked_paths.get('./usr/bin/vestara')!r}")

# 3. Run frozen ELF gates on extracted binaries and match archived native-artifacts.json
manifest_path = extract_dir / "usr/share/vestara/native-artifacts.json"
if not manifest_path.is_file():
    raise SystemExit("Stage 4 FAIL: Missing /usr/share/vestara/native-artifacts.json in .deb")
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

shim_ext = extract_dir / "usr/lib/vestara/libvestara_ewf_shim.so"
launch_ext = extract_dir / "usr/lib/vestara/vestara_ewf_sandbox_launcher"

verify_compiled_shim(shim_ext)
verify_compiled_launcher(launch_ext)

for name, path_obj in (
    ("libvestara_ewf_shim.so", shim_ext),
    ("vestara_ewf_sandbox_launcher", launch_ext),
):
    st = os.lstat(path_obj)
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o555:
        raise SystemExit(f"Stage 4 FAIL: Extracted {name} has mode {oct(mode)} != 0o555")
    digest = hashlib.sha256(path_obj.read_bytes()).hexdigest()
    expected_digest = manifest["artifacts"][name]["sha256"]
    if digest != expected_digest:
        raise SystemExit(f"Stage 4 FAIL: Extracted {name} SHA-256 {digest} != manifest {expected_digest}")
    if st.st_size != manifest["artifacts"][name]["size_bytes"]:
        raise SystemExit(f"Stage 4 FAIL: Extracted {name} size mismatch")

print(
    f"Stage 4 PASS: {deb_path.name} verified "
    f"(libewf2={manifest['libewf2_dpkg_version']}, "
    f"shim={manifest['artifacts']['libvestara_ewf_shim.so']['sha256'][:16]}..., "
    f"launcher={manifest['artifacts']['vestara_ewf_sandbox_launcher']['sha256'][:16]}...)"
)
PYEOF

FINAL_DEB="${OUT_DIR}/${DEB_BASENAME}"
mv -f "${TMP_DEB}" "${FINAL_DEB}"
(
    cd "${OUT_DIR}"
    sha256sum "${DEB_BASENAME}" | tee "${DEB_BASENAME}.sha256"
)

echo ""
echo "==> Package ready: ${FINAL_DEB}"
