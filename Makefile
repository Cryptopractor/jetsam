# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# The quality gates of the repository: build, test, coverage, lint, format,
# documentation, data synchronisation and publication checks, for the Rust
# crate and the Python package together.
#
# Authors: Chris Morrison
#
# Copyright (C) 2026 Xanagobe Development Operations
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see https://www.gnu.org/licenses/.
# ***************************************************************************
#
# Usage: make [target] [PYTHON=/path/to/python3]
#
# PYTHON must be an interpreter (3.11 or later) in which the Python package
# is installed with its development tools: pip install -e 'python[dev]'.
# 'make check' runs every gate and is what a release must pass.


PYTHON ?= python3
CARGO ?= cargo

.PHONY: all check test test-rust test-python coverage coverage-rust coverage-python \
	lint lint-rust lint-python fmt fmt-check doc data check-data publish-check help

## all             The default target: every gate.
all: check

## help            List the targets.
help:
	@sed -n 's/^## //p' Makefile

## check           Every gate, in order.
check: check-data fmt-check lint test doc publish-check

## test            Run both test suites.
test: test-rust test-python

## test-rust       The Rust unit, integration, CLI, conformance and documentation tests.
test-rust:
	$(CARGO) test --all-features

## test-python     The Python tests, the doctests and the conformance tests.
test-python:
	cd python && $(PYTHON) -m pytest

## coverage        Coverage of both implementations.
coverage: coverage-rust coverage-python

## coverage-rust   Rust line and region coverage (needs cargo-llvm-cov).
coverage-rust:
	$(CARGO) llvm-cov --all-features --show-missing-lines

## coverage-python Python statement and branch coverage; fails below 100%.
coverage-python:
	cd python && $(PYTHON) -m pytest --cov --cov-report=term-missing

## lint            Clippy (pedantic, every feature set and target) and ruff and mypy.
lint: lint-rust lint-python

## lint-rust       Clippy with warnings as errors, with and without the cli feature.
lint-rust:
	$(CARGO) clippy --all-targets --all-features -- -D warnings
	$(CARGO) clippy --lib --no-default-features -- -D warnings

## lint-python     Ruff and mypy in strict mode.
lint-python:
	cd python && $(PYTHON) -m ruff check .
	cd python && $(PYTHON) -m mypy

## fmt             Format both code bases.
fmt:
	$(CARGO) fmt
	cd python && $(PYTHON) -m ruff format .

## fmt-check       Fail if either code base is not formatted.
fmt-check:
	$(CARGO) fmt --check
	cd python && $(PYTHON) -m ruff format --check .

## doc             Build the Rust documentation, private items included, failing on any warning.
doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --all-features --document-private-items

## data            Copy data/ into the Python package and validate it with both implementations.
data:
	scripts/sync-data

## check-data      Fail if the Python package's copies of data/ are out of date.
check-data:
	scripts/sync-data --check

## publish-check   Package and verify the crate as crates.io would (nothing is uploaded).
# The verification build gets its own target directory: sharing the main one
# lets Cargo record the packaged copy's sources as the build script's inputs,
# after which the development build no longer sees changes to src/schema.rs.
publish-check:
	$(CARGO) publish --dry-run --target-dir target/publish-check
