# SPDX-License-Identifier: GPL-3.0-or-later
"""Smoke tests: the package imports and the CLI starts."""

import re

import pytest

import vestara
from vestara.cli.main import main


def test_version_is_pep440_like():
    assert re.fullmatch(r"\d+\.\d+\.\d+(\.dev\d+)?", vestara.__version__)


def test_cli_without_arguments_prints_help(capsys):
    assert main([]) == 0
    assert "usage: vestara" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert vestara.__version__ in capsys.readouterr().out
