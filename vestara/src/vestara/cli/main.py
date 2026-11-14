# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line entry point. Subcommands are added with each component."""

from __future__ import annotations

import argparse
import sys

from vestara import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vestara",
        description="VESTARA OS DFIR toolkit",
    )
    parser.add_argument("--version", action="version", version=f"vestara {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
