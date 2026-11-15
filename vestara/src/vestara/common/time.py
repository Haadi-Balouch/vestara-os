# SPDX-License-Identifier: GPL-3.0-or-later
"""UTC timestamp generation and normalisation."""

from __future__ import annotations

from datetime import datetime, timezone


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as an ISO-8601 UTC string with microsecond precision."""
    if dt.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def utc_now_iso() -> str:
    """Return the current UTC time formatted as YYYY-MM-DDTHH:MM:SS.ffffffZ."""
    return format_utc_iso(utc_now())


def parse_utc_iso(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string and normalise it to UTC."""
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp lacks timezone offset: {value!r}")
    return dt.astimezone(timezone.utc)
