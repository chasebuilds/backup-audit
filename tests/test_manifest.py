from __future__ import annotations

import hashlib
import io
import json
import os
import random
import shutil
import unicodedata
from pathlib import Path

import pytest
from conftest import T0, distinct_names, write

from backup_audit.manifest import (
    Entry,
    Manifest,
    ManifestError,
    build_tree,
    hash_file,
    hash_stream,
    localize,
    os_path,
    restore_hazards,
    scan,
)


@pytest.mark.parametrize("size", [0, 1, 4095, 4096, 4097, 300_001])
@pytest.mark.parametrize("chunk", [1, 7, 4096, 1 << 20])
def test_streaming_hash_equals_hashlib(tmp_path: Path, size: int, chunk: int) -> None:
    if chunk == 1 and size > 5000:
        pytest.skip("too slow for a 1-byte chunk")
    data = random.Random(size).randbytes(size)
    p = write(tmp_path / "f.bin", data)
    want = hashlib.sha256(data).hexdigest()
    assert hash_file(p, chunk) == (want, size)
    assert hash_stream(io.BytesIO(data), chunk) == (want, size)


class CountingReader(io.RawIOBase):
    """Fails the test if anyone asks for more than one chunk at a time."""

    def __init__(self, data: bytes, limit: int) -> None:
        self.buf, self.limit, self.max_seen = io.BytesIO(data), limit, 0

    def read(self, n: int = -1) -> bytes:
        assert 0 < n <= self.limit, "hash_stream must read in bounded chunks"
        self.max_seen = max(self.max_seen, n)
        return self.buf.read(n)


def test_hash_stream_reads_bounded_chunks() -> None:
    r = CountingReader(b"x" * 100_000, limit=4096)
    hash_stream(r, 4096)
    assert r.max_seen == 4096


def test_paths_are_posix_and_relative(tree: Path) -> None:
    m = scan(tree)
    assert "d0/s1/file2.bin" in m.entries
    assert all("\\" not in p and not p.startswith("/") for p in m.entries)
    assert m.root == "src"
    assert len(m.entries) == 61


def test_merkle_root_stable_across_scans_copies_and_mtimes(tree: Path, tmp_path: Path) -> None:
    a = scan(tree)
    assert scan(tree).merkle_root == a.merkle_root
    copy = tmp_path / "copy"
    shutil.copytree(tree, copy)
    for p in copy.rglob("*.bin"):
        os.utime(p, ns=(T0 + 999 * 10**9, T0 + 999 * 10**9))
    assert scan(copy).merkle_root == a.merkle_root  # content-only tree


def test_merkle_root_independent_of_entry_order(tree: Path) -> None:
    m = scan(tree)
    items = list(m.entries.items())
    random.Random(3).shuffle(items)
    assert build_tree(dict(items))[""] == m.merkle_root


def test_merkle_localizes_single_change(tree: Path) -> None:
    before = scan(tree)
    write(tree / "d2" / "s1" / "file3.bin", b"changed")
    after = scan(tree)
    assert after.merkle_root != before.merkle_root
    changed, visited = localize(before, after)
    assert changed == ["d2/s1/file3.bin"]
    assert visited == 3  # root, d2, d2/s1: untouched folders are never opened
    assert after.dirs["d0"] == before.dirs["d0"]
    assert after.dirs["d2/s0"] == before.dirs["d2/s0"]


def test_merkle_localizes_adds_removes_and_whole_folders(tree: Path) -> None:
    before = scan(tree)
    os.remove(tree / "d1" / "s0" / "file0.bin")
    write(tree / "d3" / "s2" / "new.bin", b"new")
    shutil.rmtree(tree / "d0" / "s2")
    changed, _ = localize(before, scan(tree))
    assert changed == sorted(["d1/s0/file0.bin", "d3/s2/new.bin"] + [f"d0/s2/file{i}.bin" for i in range(5)])


def test_identical_manifests_visit_nothing(tree: Path) -> None:
    assert localize(scan(tree), scan(tree)) == ([], 0)


def test_manifest_roundtrip_and_tamper_detection(tree: Path, tmp_path: Path) -> None:
    m = scan(tree)
    out = tmp_path / "m.json"
    m.save(out)
    loaded = Manifest.load(out)
    assert loaded.merkle_root == m.merkle_root
    assert loaded.entries["top.txt"] == m.entries["top.txt"]
    d = json.loads(out.read_text(encoding="utf-8"))
    d["entries"][0]["sha256"] = "0" * 64
    out.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ManifestError):
        Manifest.load(out)


def test_restore_hazards_unicode_and_case() -> None:
    nfc = unicodedata.normalize("NFC", "HR/Résumé.docx")
    nfd = unicodedata.normalize("NFD", "HR/Résumé.docx")
    assert nfc != nfd
    issues = restore_hazards([nfc, nfd, "Docs/Report.txt", "docs/report.TXT", "unique.txt"])
    codes = {i.code: i.paths for i in issues}
    assert sorted(codes["MH001"]) == sorted([nfc, nfd])
    assert codes["MH002"] == ["Docs/Report.txt", "docs/report.TXT"]


def test_case_collision_after_normalization() -> None:
    a = unicodedata.normalize("NFD", "CAFÉ/menu.pdf")
    b = unicodedata.normalize("NFC", "café/menu.pdf")
    issues = restore_hazards([a, b])
    assert [i.code for i in issues] == ["MH002"]


def test_no_false_hazards_on_ordinary_names(tree: Path) -> None:
    assert scan(tree).issues == []


def test_long_path_and_windows_names() -> None:
    long = "a/" * 120 + "f.txt"
    codes = [i.code for i in restore_hazards([long, "IT/aux.txt", "IT/bad:name.txt", "IT/trailing. ", "ok/file.txt"])]
    assert codes.count("MH003") == 1
    assert codes.count("MH004") == 3


def test_nfc_nfd_twins_on_disk(tmp_path: Path) -> None:
    folder = tmp_path / "t"
    nfc, nfd = (unicodedata.normalize(f, "Résumé.docx") for f in ("NFC", "NFD"))
    write(folder / nfc, b"one")
    write(folder / nfd, b"two")
    if not distinct_names(folder, nfc, nfd):
        pytest.skip("this filesystem normalizes Unicode names")
    m = scan(folder)
    assert len(m.entries) == 2
    assert any(i.code == "MH001" for i in m.issues)


def test_case_twins_on_disk(tmp_path: Path) -> None:
    folder = tmp_path / "t"
    write(folder / "Budget.xlsx", b"one")
    write(folder / "BUDGET.xlsx", b"two")
    if not distinct_names(folder, "Budget.xlsx", "BUDGET.xlsx"):
        pytest.skip("case-insensitive filesystem; covered by the pure and archive tests")
    assert any(i.code == "MH002" for i in scan(folder).issues)


def test_long_path_on_disk(tmp_path: Path) -> None:
    deep = tmp_path / "root" / "/".join(["a-fairly-long-folder-name-for-testing"] * 7)
    write(deep / "file.txt", b"deep")
    m = scan(tmp_path / "root")
    (path,) = m.entries
    assert len(path) > 260
    assert m.entries[path].sha256 == hashlib.sha256(b"deep").hexdigest()
    assert any(i.code == "MH003" for i in m.issues)


def test_symlinks_recorded_not_followed(tmp_path: Path, can_symlink: None) -> None:
    root = tmp_path / "s"
    write(root / "real" / "data.txt", b"data")
    os.symlink("real", root / "dirlink", target_is_directory=True)
    os.symlink("real/data.txt", root / "filelink")
    m = scan(root)
    assert m.entries["dirlink"].kind == "symlink"
    assert m.entries["dirlink"].target == "real"
    assert m.entries["filelink"].kind == "symlink"
    assert "dirlink/data.txt" not in m.entries
    assert any(i.code == "MH005" for i in m.issues)
    followed = scan(root, follow_symlinks=True)
    assert followed.entries["dirlink/data.txt"].sha256 == m.entries["real/data.txt"].sha256


def test_two_links_to_one_folder_are_both_followed(tmp_path: Path, can_symlink: None) -> None:
    root = tmp_path / "s"
    write(root / "real" / "data.txt", b"data")
    os.symlink("real", root / "a", target_is_directory=True)
    os.symlink("real", root / "b", target_is_directory=True)
    m = scan(root, follow_symlinks=True)
    assert {"real/data.txt", "a/data.txt", "b/data.txt"} <= set(m.entries)
    assert m.errors == []


def test_symlink_loop_is_skipped(tmp_path: Path, can_symlink: None) -> None:
    root = tmp_path / "loop"
    write(root / "a" / "f.txt", b"x")
    os.symlink("..", root / "a" / "up", target_is_directory=True)
    m = scan(root, follow_symlinks=True)
    assert "a/f.txt" in m.entries
    assert any("loop" in e["error"] for e in m.errors)


def test_symlink_change_changes_root(tmp_path: Path, can_symlink: None) -> None:
    root = tmp_path / "s"
    write(root / "x.txt", b"x")
    os.symlink("x.txt", root / "l")
    a = scan(root)
    os.remove(root / "l")
    os.symlink("y.txt", root / "l")
    b = scan(root)
    assert localize(a, b)[0] == ["l"]


def test_entry_roundtrip() -> None:
    e = Entry("a/b", "symlink", 0, 5, None, "../c")
    assert Entry.from_dict(e.to_dict()) == e


def test_os_path_is_noop_off_windows() -> None:
    if os.name == "nt":
        assert os_path("x" * 300).startswith("\\\\?\\")
    else:
        assert os_path("x" * 300) == "x" * 300
