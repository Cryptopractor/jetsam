# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Conformance tests: the cases of conformance.toml (a byte-identical copy of
# data/conformance.toml, which the Rust crate jetsam also passes), run
# against the Python package with the platform, the options and the clock
# of each case.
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

"""Conformance tests shared with the Rust crate.

Every case of the shared file becomes one test for each platform it holds
on, named after the case and the platform, so a failure says exactly which
specification the package breaks, and where. A case names its platform
(``platform``, schema 5), its options (``unsafe``) and its clock
(``age-hours``), which the judgement takes as inputs of its own and the
public functions read from the machine: so the runner calls the internal
functions that take them, and every case runs on every platform, a case
without ``platform`` once as macOS and once as any other platform.
"""

from __future__ import annotations

import hashlib
import os
import time
import tomllib
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    CleanOutcome,
    ContainsNonJunkError,
    NameVerdict,
    NonJunkReason,
    Platform,
    Verdict,
)
from junk_cleaner._clean_dir import _clean
from junk_cleaner._is_junk import _classify, _classify_aged, _classify_directory_bytes, _Judge
from junk_cleaner._pending import _Pending, _prepare
from junk_cleaner._remove_empty import _default_backend, _run

HERE = Path(__file__).resolve().parent
#: The canonical file, when the tests run from a repository checkout.
CANONICAL = HERE.parents[1] / "data" / "conformance.toml"
#: The cases, read once.
CONFORMANCE: dict[str, Any] = tomllib.loads((HERE / "conformance.toml").read_text("utf-8"))
#: The platforms of the file's vocabulary, as the judgement takes them.
HOSTS: dict[str, Platform | None] = {"macos": Platform.MACOS, "other": None}
#: Nanoseconds in an hour, and in a minute.
HOUR = 3_600 * 1_000_000_000
MINUTE = 60 * 1_000_000_000


def cases(kind: str) -> list[Any]:
    """Every case of ``kind`` on each platform it holds on, as pytest parameters.

    A case without ``platform`` holds on both, and is run under each.
    """
    return [
        pytest.param(
            case, HOSTS[host], id=f"{case.get('description', repr(case.get('name')))} ({host})"
        )
        for case in CONFORMANCE[kind]
        for host in ([case["platform"]] if "platform" in case else ["macos", "other"])
    ]


def judge(case: dict[str, Any], host: Platform | None) -> _Judge:
    """The judgement of ``case`` on ``host``, with the clock of now.

    Or as many whole minutes later as the case's ``minutes-later`` says:
    every time of every file, its change and creation times included, is
    then that much older (a ``._NAME`` read for its content goes only once
    the newest of its times is more than ten minutes old: its quiet period).
    """
    later = case.get("minutes-later", 0) * MINUTE
    return _Judge(unsafe=case.get("unsafe", False), host=host, now=time.time_ns() + later)


def build(root: Path, entries: list[str], contents: dict[str, str], age_hours: int = 0) -> None:
    """Create ``entries`` inside ``root``: names ending in "/" are folders.

    The files named in ``contents`` hold its bytes, given in hexadecimal; the
    others are empty. Every file is last modified ``age_hours`` ago, its
    change and creation times staying those of now (the owner's decision 15:
    a file's age is that of its last modification alone).
    """
    assert set(contents) <= set(entries), "contents given for a name that is no entry"
    for entry in entries:
        path = root / entry.rstrip("/")
        if entry.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.write_bytes(bytes.fromhex(contents.get(entry, "")))
            modified = time.time_ns() - age_hours * HOUR
            os.utime(path, ns=(modified, modified))


def fresh(tmp_path: Path, case: dict[str, Any]) -> Path:
    """Build the tree of ``case`` below its target ("t" when absent) in ``tmp_path``."""
    root = tmp_path.joinpath(*case.get("target", "t").split("/"))
    root.mkdir(parents=True)
    build(root, case["entries"], case.get("contents", {}), case.get("age-hours", 0))
    return root


def listing(root: Path, case: dict[str, Any]) -> list[str]:
    r"""The strings of a list of reboot operations that names the entries ``listed`` of ``case``.

    As the system would name them, below ``root``: on Windows by their NT
    paths, ``\??\`` before each; elsewhere, where no system has the list, by
    their paths. The removal, the cleaning and :func:`pending` examine and
    resolve each as for the system's own list
    (:func:`~junk_cleaner._pending._prepare`). Empty where the case names
    none: the system's own list is never read here. As the Rust crate's
    ``listing`` of its conformance harness.
    """
    prefix = "\\??\\" if os.name == "nt" else ""
    return [prefix + str(root.joinpath(*entry.split("/"))) for entry in case.get("listed", [])]


def pending(root: Path, case: dict[str, Any]) -> _Pending:
    """The list of reboot operations of ``case`` (see :func:`listing`), as judgements take it."""
    listed, _age_by = _prepare(_default_backend(), listing(root, case))
    return listed


def described(verdict: NameVerdict) -> tuple[str, str | None, str | None]:
    """Describe a verdict as (verdict, rule kind, rule key), as the file does."""
    rule = verdict.rule
    return (
        verdict.verdict.value,
        None if rule is None else rule.kind.value,
        None if rule is None else rule.key,
    )


def relative(root: Path, path: str | Path) -> str:
    """A path inside ``root`` with "/" between its components ("" for ``root`` itself)."""
    inside = Path(path).relative_to(root)
    return "" if inside == Path() else inside.as_posix()


@pytest.mark.skipif(not CANONICAL.is_file(), reason="not running from a repository checkout")
def test_copy_is_identical_to_the_repository() -> None:
    """The copy used here is byte-identical to data/conformance.toml (SHA-512)."""
    copy = hashlib.sha512((HERE / "conformance.toml").read_bytes()).hexdigest()
    canonical = hashlib.sha512(CANONICAL.read_bytes()).hexdigest()
    assert copy == canonical, "tests/conformance.toml differs; run scripts/sync-data"


def test_meta() -> None:
    """The file is a conformance file of schema 5, with enough cases of each kind."""
    assert CONFORMANCE["meta"] == {"schema": 5, "kind": "conformance"}
    assert len(CONFORMANCE["name"]) >= 50
    assert len(CONFORMANCE["dirname"]) >= 10
    assert len(CONFORMANCE["file"]) >= 10
    assert len(CONFORMANCE["tree"]) >= 24
    assert len(CONFORMANCE["clean"]) >= 20


def test_the_vocabulary_of_the_judgement_is_shared() -> None:
    """Every case names only the keys, platforms and words both runners know."""
    known = {"platform", "unsafe", "age-hours", "minutes-later"}
    shapes = {
        "name": {"name", "verdict", "rule", "key"},
        "dirname": {"name", "verdict", "rule", "key"},
        "file": {"description", "entries", "contents", "file", "verdict", "listed"},
        "tree": {"description", "target", "entries", "contents", "recursive", "expect"}
        | {"directories", "files", "entry", "reason", "listed"},
        "clean": {"description", "target", "entries", "contents", "recursive", "expect"}
        | {"removed", "entry", "reason", "listed"},
    }
    for kind, keys in shapes.items():
        for case in CONFORMANCE[kind]:
            assert set(case) <= keys | known, (kind, case)
            assert case.get("platform", "macos") in HOSTS
            assert isinstance(case.get("unsafe", False), bool)
            assert isinstance(case.get("age-hours", 0), int)
            assert isinstance(case.get("minutes-later", 0), int)
            # The listed entries are entries of the case's tree.
            assert set(case.get("listed", [])) <= set(case.get("entries", [])), (kind, case)


#: The words of the shared vocabulary of verdicts, as the Rust crate's
#: conformance harness writes them (src/tests.rs): ``pending-reboot`` (a file
#: on disk that the list of reboot operations names) included.
VERDICTS = ["junk", "unsafe", "companion", "describer", "unlisted", "pending-reboot"]


def test_the_vocabulary_of_verdicts_is_shared() -> None:
    """The package knows every verdict of the vocabulary, and no other; every case uses one."""
    assert sorted(verdict.value for verdict in Verdict) == sorted(VERDICTS)
    for kind in ("name", "dirname", "file"):
        for case in CONFORMANCE[kind]:
            assert Verdict(case["verdict"]).value in VERDICTS
    # A name alone cannot know the list: only a file on disk is pending a restart.
    for kind in ("name", "dirname"):
        assert all(case["verdict"] != "pending-reboot" for case in CONFORMANCE[kind])


#: The words of the shared vocabulary of reasons, as the Rust crate's
#: conformance harness writes them (src/tests.rs): every one must be a
#: reason the package knows, ``named-streams`` and ``pending-reboot``
#: (Windows only) included.
REASONS = [
    "unlisted",
    "unsafe",
    "not-regular",
    "subdirectory",
    "mount-point",
    "accompanies",
    "inside-unsafe",
    "named-streams",
    "unsafe-suspended",
    "pending-reboot",
]


def test_the_vocabulary_of_reasons_is_shared() -> None:
    """The package knows every word of the vocabulary, and no other; every case uses one."""
    assert sorted(reason.value for reason in NonJunkReason) == sorted(REASONS)
    for kind, accepted in (("tree", "removed"), ("clean", "cleaned")):
        for case in CONFORMANCE[kind]:
            if case["expect"] != accepted:
                assert NonJunkReason(case["reason"]).value in REASONS


@pytest.mark.parametrize(("case", "host"), cases("name"))
def test_names_classify_as_specified(case: dict[str, Any], host: Platform | None) -> None:
    """Every file-name case classifies as the file says (a name has an age only if given one)."""
    age = case["age-hours"] * HOUR if "age-hours" in case else None
    verdict = _classify_aged(case["name"].encode(), judge(case, host), age)
    assert described(verdict) == (case["verdict"], case.get("rule"), case.get("key"))


@pytest.mark.parametrize(("case", "host"), cases("dirname"))
def test_directory_names_classify_as_specified(case: dict[str, Any], host: Platform | None) -> None:
    """Every directory-name case classifies as the file says; options and ages change no folder."""
    verdict = _classify_directory_bytes(case["name"].encode(), host)
    assert described(verdict) == (case["verdict"], case.get("rule"), case.get("key"))


@pytest.mark.parametrize(("case", "host"), cases("file"))
def test_files_classify_as_specified(
    case: dict[str, Any], host: Platform | None, tmp_path: Path
) -> None:
    """Every file on disk classifies as the file says, its neighbours, contents and list counted."""
    build(tmp_path, case["entries"], case.get("contents", {}), case.get("age-hours", 0))
    verdict = _classify(tmp_path / case["file"], judge(case, host), pending(tmp_path, case))
    assert verdict.verdict.value == case["verdict"]


@pytest.mark.parametrize(("case", "host"), cases("tree"))
def test_trees_remove_as_specified(
    case: dict[str, Any], host: Platform | None, tmp_path: Path
) -> None:
    """Every tree is removed, or refused untouched, exactly as the file says.

    The directory to remove is ``t`` in a fresh folder, or the case's
    ``target`` (a relative path, "/"-separated), whose folders are created
    first.
    """
    root = fresh(tmp_path, case)
    judged = judge(case, host)

    def remove() -> Any:
        """Remove the tree as the case judges it."""
        return _run(
            _default_backend(),
            root,
            case["recursive"],
            remove=True,
            unsafe=judged.unsafe,
            host=host,
            now=judged.now,
            reboot=listing(root, case),
        )

    if case["expect"] == "removed":
        outcome = remove()
        assert (outcome.directories_removed, outcome.files_removed) == (
            case["directories"],
            case["files"],
        )
        assert not root.exists()
        return
    with pytest.raises(ContainsNonJunkError) as caught:
        remove()
    # The entry is compared with "/" between components, whatever the platform;
    # the directory to remove itself is the empty entry, as in the Rust harness.
    # The reason is read as a word of the shared vocabulary, so that a word
    # the package does not know fails here rather than passing unnoticed.
    found = (relative(root, caught.value.path), caught.value.reason)
    assert found == (case["entry"], NonJunkReason(case["reason"]))
    for listed in case["entries"]:
        assert (root / listed.rstrip("/")).exists(), "a refused tree must be untouched"


@pytest.mark.parametrize(("case", "host"), cases("clean"))
def test_cleanings_remove_as_specified(
    case: dict[str, Any], host: Platform | None, tmp_path: Path
) -> None:
    """Every cleaning removes exactly the files the file says, in its order, and nothing else.

    The check runs first, and must report the same and remove nothing; then
    the cleaning, which must leave every other entry, every folder
    included. A refused target is refused by both, untouched.
    """
    root = fresh(tmp_path, case)
    judged = judge(case, host)

    def clean(*, remove: bool) -> CleanOutcome:
        """Clean, or check, the tree as the case judges it."""
        return _clean(
            _default_backend(),
            root,
            recursive=case["recursive"],
            unsafe=judged.unsafe,
            remove=remove,
            host=host,
            now=judged.now,
            reboot=listing(root, case),
        )

    if case["expect"] != "cleaned":
        for remove in (False, True):
            with pytest.raises(ContainsNonJunkError) as caught:
                clean(remove=remove)
            found = (relative(root, caught.value.path), caught.value.reason)
            assert found == (case["entry"], NonJunkReason(case["reason"]))
        for listed in case["entries"]:
            assert (root / listed.rstrip("/")).exists(), "a refused target must be untouched"
        return
    checked = clean(remove=False)
    assert [relative(root, path) for path in checked.removed] == case["removed"]
    for listed in case["entries"]:
        assert (root / listed.rstrip("/")).exists(), "a check removes nothing"
    cleaned = clean(remove=True)
    assert [relative(root, path) for path in cleaned.removed] == case["removed"]
    for listed in case["entries"]:
        name = listed.rstrip("/")
        assert (root / name).exists() != (name in case["removed"]), name
    assert root.is_dir(), "the target is never removed"
