# SPDX-License-Identifier: GPL-3.0-or-later
"""Automated tests for VESTARA OS v0.3.0 Graphical Live Workstation & automount prevention."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET

from vestara.dashboard.server import create_workstation_server

REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_script_module(script_path: Path, module_name: str):
    loader = importlib.machinery.SourceFileLoader(module_name, str(script_path))
    spec = importlib.util.spec_from_loader(module_name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestV030GraphicalLivePolicies(unittest.TestCase):
    """Static and structural checks for v0.3.0 desktop stack, autostart, and automount prevention."""

    def test_01_desktop_package_list_minimal_and_excludes_automount_and_bloat(self) -> None:
        pkg_file = REPO_ROOT / "live-build" / "config" / "package-lists" / "vestara-desktop.list.chroot"
        self.assertTrue(pkg_file.is_file(), "Missing vestara-desktop.list.chroot")
        pkgs = {
            ln.strip()
            for ln in pkg_file.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        }
        for required in (
            "xserver-xorg-core",
            "xserver-xorg-input-libinput",
            "lightdm",
            "lightdm-gtk-greeter",
            "xfwm4",
            "xfce4-session",
            "xfce4-panel",
            "xfce4-settings",
            "xfdesktop4",
            "xfce4-terminal",
            "thunar",
            "firefox-esr",
            "zenity",
            "xclip",
            "dbus-user-session",
            "libpam-systemd",
            "polkitd",
        ):
            self.assertIn(required, pkgs, f"Missing required graphical package: {required}")

        for forbidden in (
            "udisks2",
            "thunar-volman",
            "gvfs",
            "gvfs-daemons",
            "gvfs-backends",
            "gvfs-fuse",
            "usbmount",
            "autofs",
            "openssh-server",
            "libreoffice",
            "vlc",
            "gimp",
            "gcc",
            "libc6-dev",
            "libewf-dev",
            "make",
        ):
            self.assertNotIn(forbidden, pkgs, f"Forbidden package present in desktop list: {forbidden}")

    def test_02_automount_prevention_defense_in_depth_configs(self) -> None:
        inc = REPO_ROOT / "live-build" / "config" / "includes.chroot"

        udev = (inc / "etc/udev/rules.d/99-vestara-evidence-guard.rules").read_text(encoding="utf-8")
        self.assertIn('ENV{UDISKS_AUTO}="0"', udev)
        self.assertIn('ENV{UDISKS_IGNORE}="1"', udev)
        self.assertIn('ENV{UDISKS_PRESENTATION_HIDE}="1"', udev)

        polkit = (inc / "etc/polkit-1/rules.d/49-vestara-no-automount.rules").read_text(encoding="utf-8")
        self.assertIn("org.freedesktop.udisks2.filesystem-mount", polkit)
        self.assertIn("org.freedesktop.udisks2.encrypted-unlock", polkit)
        self.assertIn("polkit.Result.NO", polkit)

        xfconf_dir = inc / "etc/xdg/xfce4/xfconf/xfce-perchannel-xml"
        # Parse XML strictly and verify every automount/autoopen/removable property is false
        volman_root = ET.fromstring((xfconf_dir / "thunar-volman.xml").read_text(encoding="utf-8"))
        self.assertEqual(volman_root.attrib.get("name"), "thunar-volman")
        volman_props = {p.attrib["name"]: p.find("property").attrib["value"] for p in volman_root.findall("property")}
        for key in ("automount-drives", "automount-media", "autobrowse", "autoopen", "autorun"):
            self.assertEqual(volman_props.get(key), "false", f"thunar-volman {key} must be false")

        thunar_root = ET.fromstring((xfconf_dir / "thunar.xml").read_text(encoding="utf-8"))
        thunar_props = {p.attrib["name"]: p.attrib["value"] for p in thunar_root.findall("property")}
        self.assertEqual(thunar_props.get("misc-volume-management"), "false")

        desk_root = ET.fromstring((xfconf_dir / "xfce4-desktop.xml").read_text(encoding="utf-8"))
        file_icons = desk_root.find(".//property[@name='file-icons']")
        self.assertIsNotNone(file_icons)
        assert file_icons is not None
        icon_props = {p.attrib["name"]: p.attrib["value"] for p in file_icons.findall("property")}
        for key in ("show-removable", "show-filesystem", "show-device-removable", "show-device-fixed"):
            self.assertEqual(icon_props.get(key), "false", f"xfce4-desktop {key} must be false")

        hook = (
            REPO_ROOT / "live-build/config/hooks/live/0050-vestara-forensic-policy.hook.chroot"
        ).read_text(encoding="utf-8")
        self.assertIn("systemctl mask udisks2.service", hook)
        self.assertIn("gvfs-udisks2-volume-monitor.service", hook)
        self.assertIn("systemctl mask swap.target", hook)
        self.assertIn("systemctl mask ssh.service ssh.socket", hook)
        self.assertIn("vestara-workstation.service", hook)

    def test_03_lightdm_autologin_least_privilege_and_systemd_ordering(self) -> None:
        inc = REPO_ROOT / "live-build" / "config" / "includes.chroot"
        ldm = (inc / "etc/lightdm/lightdm.conf.d/50-vestara-autologin.conf").read_text(encoding="utf-8")
        self.assertIn("autologin-user=investigator", ldm)
        self.assertNotIn("autologin-user=root", ldm)
        self.assertIn("autologin-session=xfce", ldm)
        self.assertIn("allow-guest=false", ldm)

        order = (inc / "etc/systemd/system/lightdm.service.d/10-after-live-config.conf").read_text(encoding="utf-8")
        self.assertIn("After=live-config.service", order)

        unit = (REPO_ROOT / "packaging/debian/systemd/vestara-workstation.service").read_text(encoding="utf-8")
        self.assertIn("--no-print-token", unit)
        self.assertIn("--cases-root /cases", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertNotIn("User=root", unit)

        autostart = (inc / "etc/xdg/autostart/vestara-workstation-autostart.desktop").read_text(encoding="utf-8")
        self.assertIn("Exec=/usr/bin/vestara-workstation-session --autostart", autostart)
        self.assertNotIn("?token=", autostart)

    def test_04_offline_firefox_esr_policy_and_zero_url_tokens(self) -> None:
        inc = REPO_ROOT / "live-build" / "config" / "includes.chroot"
        pol = json.loads((inc / "etc/firefox-esr/policies/policies.json").read_text(encoding="utf-8"))
        p = pol["policies"]
        self.assertTrue(p["DisableTelemetry"])
        self.assertTrue(p["DisablePocket"])
        self.assertTrue(p["DisableFirefoxAccounts"])
        self.assertFalse(p["CaptivePortal"])
        self.assertFalse(p["NetworkPrediction"])
        self.assertEqual(p["Homepage"]["URL"], "http://127.0.0.1:8484/")
        self.assertNotIn("token=", json.dumps(pol))

    def test_05_session_launcher_readiness_probe_and_failure_handling(self) -> None:
        launcher = _load_script_module(
            REPO_ROOT / "packaging/debian/scripts/vestara-workstation-session",
            "vestara_workstation_session_mod",
        )
        # Verify non-loopback host is rejected fail-closed
        self.assertEqual(launcher.main(["--host", "0.0.0.0", "--check-only"]), 2)

        # Verify unreachable loopback port fails cleanly in --check-only mode
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        ok_closed, _detail = launcher.probe_backend_ready("127.0.0.1", closed_port, timeout=0.5)
        self.assertFalse(ok_closed)
        self.assertEqual(launcher.main(["--port", str(closed_port), "--check-only"]), 1)

        # Verify live loopback workstation backend passes readiness probe cleanly
        tmp = Path(tempfile.mkdtemp(prefix="vestara-v030-probe-"))
        try:
            srv = create_workstation_server(
                cases_root=tmp,
                host="127.0.0.1",
                port=0,
                auth_token_dir=tmp / "tok",
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                ok_live, detail_live = launcher.probe_backend_ready("127.0.0.1", port, timeout=2.0)
                self.assertTrue(ok_live, f"Expected live backend ready, got: {detail_live}")
                self.assertEqual(launcher.main(["--port", str(port), "--check-only"]), 0)
                self.assertEqual(launcher.main(["--port", str(port), "--no-browser"]), 0)
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix", "POSIX 0700/0600 token file security checks require POSIX")
    def test_06_token_helper_enforces_0700_0600_and_rejects_symlinks(self) -> None:
        helper = _load_script_module(
            REPO_ROOT / "packaging/debian/scripts/vestara-workstation-token",
            "vestara_workstation_token_mod",
        )
        tmp = Path(tempfile.mkdtemp(prefix="vestara-v030-tok-"))
        try:
            tok_dir = tmp / "ws"
            srv = create_workstation_server(
                cases_root=tmp,
                host="127.0.0.1",
                port=0,
                auth_token_dir=tok_dir,
            )
            try:
                path_found, tok_val = helper.read_active_workstation_token(tok_dir)
                self.assertEqual(tok_val, srv.vestara_state.auth_token)
                self.assertEqual(stat.S_IMODE(path_found.stat().st_mode), 0o600)

                # Tamper directory mode -> must fail closed with PermissionError
                os.chmod(tok_dir, 0o755)
                with self.assertRaises(PermissionError):
                    helper.read_active_workstation_token(tok_dir)
                os.chmod(tok_dir, 0o700)

                # Tamper token file mode -> must fail closed with PermissionError
                os.chmod(path_found, 0o644)
                with self.assertRaises(PermissionError):
                    helper.read_active_workstation_token(tok_dir)
                os.chmod(path_found, 0o600)

                # Symlinked token directory -> must fail closed with PermissionError
                sym_dir = tmp / "ws_link"
                os.symlink(tok_dir, sym_dir)
                with self.assertRaises(PermissionError):
                    helper.read_active_workstation_token(sym_dir)
            finally:
                srv.server_close()
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
