# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# The quality gates of the repository: build, test, coverage, lint, format,
# documentation, data synchronisation, minimum Rust version and publication
# checks, for the Rust crate and the Python package together.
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
# Usage: make [target] [PYTHON=/path/to/python3] [CARGO='cargo +toolchain']
#             [LOCKED=]
#
# PYTHON must be an interpreter (3.11 or later) in which the Python package
# is installed with its development tools: pip install -e 'python[dev]'.
# PYTHON and CARGO are passed to scripts/sync-data as well, so every target
# uses the same interpreter and the same cargo.
#
# 'make check' runs every gate, in order, and is what a release must pass.
#
# Two Rust toolchains, two promises:
#   - The gates (rustfmt, Clippy with warnings as errors, rustdoc with
#     warnings as errors, the tests and coverage) need the current stable
#     Rust: GATES_RUST below, checked first by 'toolchain'. rustfmt, Clippy
#     and rustdoc change from one release to the next, so an older release
#     can fail a gate on correct code (Clippy 1.89 does, in four places), and
#     a gate can only be verified with one release at a time.
#   - The crate promises its users that it builds and passes its tests on its
#     rust-version (MSRV, read from Cargo.toml). 'msrv' verifies that promise
#     with that very toolchain, through rustup: it builds the library with
#     and without the cli feature and runs every test.
#
# Cargo.lock is tracked: no gate rewrites it (LOCKED=--locked), and a stale
# lock file fails the gate instead. Pass LOCKED= to let cargo update it.

PYTHON ?= python3
CARGO ?= cargo
RUSTUP ?= rustup
LOCKED ?= --locked

# The minimum supported Rust version, as Cargo.toml states it.
MSRV := $(shell awk -F '"' '$$1 == "rust-version = " { print $$2; exit }' Cargo.toml)

# The Rust release the gates were last verified with: the current stable
# Rust when they were. Raise it whenever the gates are verified with a newer
# release; a newer toolchain is accepted, an older one is refused.
GATES_RUST := 1.100

# The Rust coverage gate: the number of source lines that no test runs may
# not grow beyond this. llvm-cov counts them as it lists them under
# --show-missing-lines (each line once), not as the "Missed Lines" column of
# its table, which counts a line once per compiled instance. The project's
# standard is complete coverage, and the gate holds it: no line goes
# untested (measured on macOS with GATES_RUST on 30th November 2026, when the
# lines left by the hostile review were covered or removed). Code that only
# another platform compiles is measured where it is compiled. Never raise it
# without a reason recorded here. The Python gate is 100% of statements and
# branches (fail_under in python/pyproject.toml).
RUST_UNCOVERED_LINES_MAX ?= 0

.PHONY: all check toolchain test test-rust test-python coverage coverage-rust coverage-python \
	lint lint-rust lint-python fmt fmt-check doc msrv data check-data publish-check help

# The gates run one after another, in the order 'check' lists them, even
# under make -j: their order is part of what 'check' promises.
.NOTPARALLEL:

## all             The default target: every gate.
all: check

## help            List the targets.
help:
	@sed -n 's/^## //p' Makefile

## check           Every gate, in order: what a release must pass.
check: toolchain check-data fmt-check lint test coverage doc msrv publish-check

## toolchain       Fail unless cargo is GATES_RUST (the current stable Rust) or later.
toolchain:
	@version="$$($(CARGO) --version)" || { \
		echo "make: '$(CARGO) --version' failed: install Rust with rustup (https://rustup.rs)" >&2; \
		exit 2; \
	}; \
	number="$$(echo "$$version" | awk '{ print $$2 }')"; \
	echo "toolchain: $$version; the gates need Rust $(GATES_RUST) or later, the crate $(MSRV) or later"; \
	if ! awk -v have="$${number%%-*}" -v need="$(GATES_RUST)" 'BEGIN { \
		n = split(have, a, "."); m = split(need, b, "."); \
		for (i = 1; i <= 3; i++) { \
			x = (i <= n) ? a[i] + 0 : 0; y = (i <= m) ? b[i] + 0 : 0; \
			if (x != y) { exit (x < y) } \
		} \
		exit 0 }'; \
	then \
		echo "make: the gates need Rust $(GATES_RUST) or later, the current stable release" >&2; \
		echo "make: (rustup update stable); $$number is older, and its rustfmt, Clippy and" >&2; \
		echo "make: rustdoc can fail a gate on correct code. The crate itself builds and" >&2; \
		echo "make: passes its tests on Rust $(MSRV): 'make msrv' verifies that." >&2; \
		exit 2; \
	fi

## test            Run both test suites.
test: test-rust test-python

## test-rust       The Rust unit, integration, CLI, conformance and documentation tests.
test-rust:
	$(CARGO) test $(LOCKED) --all-features

## test-python     The Python tests, the doctests and the conformance tests.
test-python:
	cd python && $(PYTHON) -m pytest

## coverage        Coverage of both implementations; each fails below its floor.
coverage: coverage-rust coverage-python

## coverage-rust   Rust line coverage (needs cargo-llvm-cov); fails above RUST_UNCOVERED_LINES_MAX missed lines.
coverage-rust:
	@$(CARGO) llvm-cov --version > /dev/null 2>&1 || { \
		echo "make: Rust coverage needs cargo-llvm-cov: cargo install cargo-llvm-cov" >&2; \
		exit 2; \
	}
	$(CARGO) llvm-cov $(LOCKED) --all-features --show-missing-lines \
		--fail-uncovered-lines $(RUST_UNCOVERED_LINES_MAX) || { \
		echo "make: Rust coverage failed: a test failed, or more than $(RUST_UNCOVERED_LINES_MAX) lines" >&2; \
		echo "make: are run by no test (they are listed above under 'Uncovered Lines')" >&2; \
		exit 2; \
	}

## coverage-python Python statement and branch coverage; fails below 100%.
coverage-python:
	cd python && $(PYTHON) -m pytest --cov --cov-report=term-missing

## lint            Clippy (pedantic, every feature set and target) and ruff and mypy.
lint: lint-rust lint-python

## lint-rust       Clippy with warnings as errors, with and without the cli feature.
lint-rust:
	$(CARGO) clippy $(LOCKED) --all-targets --all-features -- -D warnings
	$(CARGO) clippy $(LOCKED) --lib --no-default-features -- -D warnings

## lint-python     Ruff, and mypy in strict mode as each platform (the ctypes code is Windows').
lint-python:
	cd python && $(PYTHON) -m ruff check .
	cd python && $(PYTHON) -m mypy
	cd python && $(PYTHON) -m mypy --platform linux
	cd python && $(PYTHON) -m mypy --platform win32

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
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc $(LOCKED) --no-deps --all-features --document-private-items

## msrv            Build and test the crate with its minimum supported Rust (MSRV; needs rustup).
# The MSRV build gets its own target directory, so that it and the stable
# build do not take turns invalidating each other's artefacts.
msrv:
	@test -n "$(MSRV)" || { echo "make: Cargo.toml states no rust-version" >&2; exit 2; }
	@command -v $(RUSTUP) > /dev/null 2>&1 || { \
		echo "make: 'make msrv' needs rustup (https://rustup.rs) to run Rust $(MSRV)" >&2; \
		exit 2; \
	}
	@$(RUSTUP) run $(MSRV) cargo --version > /dev/null 2>&1 || { \
		echo "make: Rust $(MSRV) is not installed: rustup toolchain install $(MSRV) --profile minimal" >&2; \
		exit 2; \
	}
	$(RUSTUP) run $(MSRV) cargo build $(LOCKED) --lib --no-default-features --target-dir target/msrv
	$(RUSTUP) run $(MSRV) cargo test $(LOCKED) --all-features --target-dir target/msrv

## data            Copy data/ into the Python package and validate it with both implementations.
data:
	PYTHON='$(PYTHON)' CARGO='$(CARGO)' scripts/sync-data

## check-data      Fail if the Python package's copies of data/ are out of date.
check-data:
	PYTHON='$(PYTHON)' CARGO='$(CARGO)' scripts/sync-data --check

## publish-check   Package and verify the crate as crates.io would (nothing is uploaded).
# The verification build gets its own target directory: sharing the main one
# lets Cargo record the packaged copy's sources as the build script's inputs,
# after which the development build no longer sees changes to src/schema.rs.
publish-check:
	$(CARGO) publish $(LOCKED) --dry-run --target-dir target/publish-check
