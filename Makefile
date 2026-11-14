# SPDX-License-Identifier: GPL-3.0-or-later
#
# Top-level entry points. Run these inside the Debian 13 build VM.
# Targets that are not implemented yet fail loudly instead of pretending.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

PYTHON ?= python3

.PHONY: help test kernel iso proof clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

test: ## Run the Python unit tests
	cd vestara && PYTHONPATH=src $(PYTHON) -m pytest -q tests/unit

kernel: ## Fetch, verify, patch and build the VESTARA kernel packages
	@echo "make kernel: not implemented yet (milestone 1, see docs/adr and kernel/README.md)" >&2; exit 1

iso: ## Build the live ISO
	@echo "make iso: not implemented yet (milestone 1, see live-build/README.md)" >&2; exit 1

proof: ## Collect proof-of-customisation artefacts into proof/<tag>/
	@echo "make proof: not implemented yet" >&2; exit 1

clean: ## Remove Python build artefacts (kernel and ISO trees have their own clean scripts)
	find vestara -type d \( -name __pycache__ -o -name .pytest_cache -o -name '*.egg-info' \) -prune -exec rm -rf {} +
