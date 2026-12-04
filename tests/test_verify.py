from __future__ import annotations

import os
import random
import shutil
import unicodedata
from pathlib import Path

import pytest
from conftest import T0, write

from backup_audit.generate import flip_bit, truncate
from backup_audit.manifest import Entry, scan
from backup_audit.verify import classify, verify_tree


@pytest.fixture
def pair(tree: Path, tmp_path: Path):
    copy = tmp_path / "copy"
    shutil.copytree(tree, copy)
    return scan(tree), copy


def test_clean_copy_verifies(pair) -> None:
    m, copy = pair
    r = verify_tree(m, copy)
    assert r.ok and r.counts() == {}
    assert r.bytes_hashed == m.total_bytes


def test_bit_flip_same_mtime_is_silent_corruption(pair) -> None:
    m, copy = pair
    target = copy / "d1" / "s2" / "file4.bin"
    before = os.stat(target)
    assert flip_bit(str(target), random.Random(1))
    after = os.stat(target)
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
    r = verify_tree(m, copy)
    assert r.paths("silent_corruption") == {"d1/s2/file4.bin"}
    assert len(r.diffs) == 1


def test_fast_mode_cannot_see_bit_rot(pair) -> None:
    m, copy = pair
    flip_bit(str(copy / "d0" / "s0" / "file1.bin"), random.Random(2))
    assert verify_tree(m, copy, fast=True).ok  # the documented blind spot of size+mtime checks


def test_bit_flip_with_new_mtime_is_a_change(pair) -> None:
    m, copy = pair
    p = copy / "d0" / "s0" / "file1.bin"
    flip_bit(str(p), random.Random(2))
    os.utime(p, ns=(T0 + 3600 * 10**9, T0 + 3600 * 10**9))
    assert verify_tree(m, copy).paths("changed") == {"d0/s0/file1.bin"}


def test_truncation(pair) -> None:
    m, copy = pair
    p = copy / "d3" / "s1" / "file2.bin"
    info = truncate(str(p), random.Random(3))
    r = verify_tree(m, copy)
    assert r.paths("truncated") == {"d3/s1/file2.bin"}
    assert f"only {info['to']} of {info['from']} bytes" in r.diffs[0].detail
    fast = verify_tree(m, copy, fast=True)
    assert fast.paths("truncated") == {"d3/s1/file2.bin"}  # size change is visible without hashing


def test_missing_extra_and_partial(pair) -> None:
    m, copy = pair
    os.remove(copy / "top.txt")
    write(copy / "d0" / "stray.tmp", b"?")
    r = verify_tree(m, copy)
    assert r.paths("missing") == {"top.txt"}
    assert r.paths("extra") == {"d0/stray.tmp"}
    assert verify_tree(m, copy, partial=True).paths("missing") == set()


def test_grown_file_is_changed_not_truncated(pair) -> None:
    m, copy = pair
    p = copy / "top.txt"
    write(p, p.read_bytes() + b"more")
    assert verify_tree(m, copy).paths("changed") == {"top.txt"}


def test_normalization_mismatch(tmp_path: Path) -> None:
    nfd = unicodedata.normalize("NFD", "Café.txt")
    nfc = unicodedata.normalize("NFC", "Café.txt")
    write(tmp_path / "src" / nfd, b"menu")
    write(tmp_path / "dst" / nfc, b"menu")
    if nfd not in os.listdir(tmp_path / "src"):
        pytest.skip("this filesystem rewrites Unicode names")
    m = scan(tmp_path / "src")
    r = verify_tree(m, tmp_path / "dst")
    assert [d.kind for d in r.diffs] == ["normalization_mismatch"]
    assert "content matches" in r.diffs[0].detail


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot create the name under test")
def test_copy_specific_hazards_are_reported(pair) -> None:
    m, copy = pair
    write(copy / "IT" / "aux.cfg", b"x")
    assert [i.code for i in verify_tree(m, copy).issues] == ["MH004"]


@pytest.mark.parametrize(
    ("act", "kind"),
    [
        (Entry("f", "file", 100, T0, "aa"), None),
        (Entry("f", "file", 100, T0 + 1 * 10**9, "bb"), "silent_corruption"),
        (Entry("f", "file", 100, T0 + 60 * 10**9, "bb"), "changed"),
        (Entry("f", "file", 40, T0, "bb"), "truncated"),
        (Entry("f", "file", 0, T0, "bb"), "truncated"),
        (Entry("f", "file", 101, T0, "bb"), "changed"),
        (Entry("f", "symlink", 0, T0, None, "x"), "type_changed"),
    ],
)
def test_classify_table(act: Entry, kind: str | None) -> None:
    exp = Entry("f", "file", 100, T0, "aa")
    d = classify(exp, act)
    assert (d.kind if d else None) == kind
