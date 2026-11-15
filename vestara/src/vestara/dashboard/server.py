# SPDX-License-Identifier: GPL-3.0-or-later
"""Local-only (127.0.0.1) DFIR Web Dashboard for VESTARA."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vestara.case.db import CaseWorkspace
from vestara.common.hashing import canonical_json_bytes
from vestara.reporting.report import build_case_summary_dict, render_html_report


class _DashboardHandler(BaseHTTPRequestHandler):
    workspace: CaseWorkspace

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        summary = build_case_summary_dict(self.workspace)

        if route == "/":
            body = render_html_report(summary).encode("utf-8")
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", body)
        elif route == "/api/summary":
            self._send_json(summary)
        elif route == "/api/case":
            self._send_json(summary["case"])
        elif route == "/api/evidence":
            self._send_json(summary["evidence"])
        elif route == "/api/artifacts":
            self._send_json(summary["artifacts"])
        elif route == "/api/findings":
            self._send_json(summary["findings"])
        elif route == "/api/timeline":
            self._send_json(summary["timeline"])
        elif route == "/api/custody":
            self._send_json(summary["custody"])
        else:
            self._send_json({"error": "Not found", "path": route}, status=HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        self._send(status, "application/json; charset=utf-8", canonical_json_bytes(payload))

    def _send(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def create_dashboard_server(
    case_dir: Path | str,
    host: str = "127.0.0.1",
    port: int = 8484,
) -> HTTPServer:
    """Create a localhost-bound HTTPServer for the given case workspace."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"VESTARA dashboard must bind only to loopback (127.0.0.1), refused host={host!r}"
        )
    ws = CaseWorkspace(case_dir)
    ws.load_metadata()

    handler_cls = type(
        "VestaraBoundDashboardHandler",
        (_DashboardHandler,),
        {"workspace": ws},
    )
    return HTTPServer((host, port), handler_cls)
