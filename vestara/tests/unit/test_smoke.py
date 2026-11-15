# SPDX-License-Identifier: GPL-3.0-or-later
"""Smoke tests: the package imports and the CLI starts (compatible with unittest and pytest)."""

from contextlib import redirect_stdout
import io
import re
import unittest

import vestara
from vestara.cli.main import main


class TestSmoke(unittest.TestCase):
    def test_version_is_pep440_like(self) -> None:
        self.assertIsNotNone(re.fullmatch(r"\d+\.\d+\.\d+(\.dev\d+)?", vestara.__version__))

    def test_cli_without_arguments_prints_help(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertIn("usage: vestara", buf.getvalue())

    def test_cli_version(self) -> None:
        buf = io.StringIO()
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(buf):
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(vestara.__version__, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
