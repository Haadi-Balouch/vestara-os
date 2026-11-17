# SPDX-License-Identifier: GPL-3.0-or-later
#
# Top-level entry points. Run these inside the Debian 13 build VM.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

PYTHON ?= python3

.PHONY: help test kernel-fetch kernel-inspect kernel-prep kernel kernel-test iso proof clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

test: ## Run the Python unit tests
	cd vestara && VESTARA_ALLOW_TEST_CRYPTO=1 PYTHONPATH=src $(PYTHON) -m unittest discover -s tests/unit -p "test_*.py" -v

kernel-fetch: ## Fetch, verify and extract the pinned Debian 6.12 kernel source
	bash kernel/scripts/fetch-source.sh

kernel-inspect: ## Inspect block-layer read-only interfaces in the extracted 6.12 tree
	bash kernel/scripts/inspect-block-ro.sh

kernel-prep: ## Apply the VESTARA kernel patch, generate .patch file, and verify .config
	bash kernel/scripts/build-kernel.sh --prep-only

kernel: ## Build the custom VESTARA kernel .deb packages
	bash kernel/scripts/build-kernel.sh

kernel-test: ## Run in-VM Evidence Device Protection tests (requires booted -vestara kernel)
	bash kernel/tests/test-evidence-protection.sh

iso: ## Build the VESTARA live ISO (baseline stock kernel, or custom kernel if built)
	bash live-build/scripts/build-iso.sh

proof: ## Collect proof-of-customisation artefacts into proof/v0.1/
	bash tools/collect-proof.sh

clean: ## Remove Python build artefacts
	find vestara -type d \( -name __pycache__ -o -name .pytest_cache -o -name '*.egg-info' \) -prune -exec rm -rf {} +
