# SPDX-License-Identifier: GPL-3.0-or-later
#
# Top-level entry points. Run these inside the Debian 13 build VM.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

PYTHON ?= python3
PROOF_TAG ?= v0.3.0

.PHONY: help test test-privileged deb kernel-fetch kernel-inspect kernel-prep kernel kernel-test iso proof clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

test: ## Run the Python unit tests (uses Debian python3-cryptography on Linux)
	cd vestara && unset VESTARA_ALLOW_TEST_CRYPTO && PYTHONPATH=src $(PYTHON) -m unittest discover -s tests/unit -p "test_*.py" -v

test-privileged: ## Run privileged Mode 1 E01 acquisition/verification tests (requires root/sudo)
	cd vestara && unset VESTARA_ALLOW_TEST_CRYPTO && PYTHONPATH=src $(PYTHON) -m unittest discover -s tests/unit -p "test_e01_acquisition_orchestration.py" -v

deb: ## Build and Stage-4-verify out/vestara-tools_0.3.0-1_amd64.deb offline
	bash packaging/scripts/build-deb.sh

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

iso: ## Build vestara-tools .deb and clean VESTARA OS v0.3.0 graphical hybrid live ISO
	bash live-build/scripts/build-iso.sh

proof: ## Collect text-only verification proof artefacts into proof/$(PROOF_TAG)/
	bash tools/collect-proof.sh $(PROOF_TAG)

clean: ## Remove Python build artefacts
	find vestara -type d \( -name __pycache__ -o -name .pytest_cache -o -name '*.egg-info' \) -prune -exec rm -rf {} +
