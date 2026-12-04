from __future__ import annotations

import io
import os
import random
import shutil
import tarfile
import zipfile
from pathlib import Path

import pytest
from conftest import write

from backup_audit.archive import unsafe_member_reason, verify_archive
from backup_audit.generate import (
    flip_bit,
    truncate,
    write_evil_tar,
    write_evil_zip,
    write_tar,
    write_zip,
)
from backup_audit.manifest import scan


@pytest.mark.parametrize("fmt", ["zip", "w", "w:gz", "w:bz2", "w:xz"])
def test_clean_archives_verify(tree: Path, tmp_path: Path, fmt: str) -> None:
    m = scan(tree)
    dest = tmp_path / ("a.zip" if fmt == "zip" else f"a.tar{fmt[1:].replace(':', '.')}")
    write_zip(tree, m, dest) if fmt == "zip" else write_tar(tree, m, dest, mode=fmt)
    r = verify_archive(m, dest)
    assert r.ok, r.diffs[:3]
    assert r.mode == ("zip" if fmt == "zip" else "tar")
    assert r.bytes_hashed == m.total_bytes


def test_no_prefix_and_explicit_strip(tree: Path, tmp_path: Path) -> None:
    m = scan(tree)
    write_tar(tree, m, tmp_path / "flat.tar", mode="w", prefix="")
    assert verify_archive(m, tmp_path / "flat.tar").ok
    write_tar(tree, m, tmp_path / "deep.tar", mode="w", prefix="backup/2026-11-30/")
    assert verify_archive(m, tmp_path / "deep.tar").ok
    assert not verify_archive(m, tmp_path / "deep.tar", strip=0).ok


def _tamper_copy(tree: Path, tmp_path: Path) -> tuple[Path, dict]:
    copy = tmp_path / "bad"
    shutil.copytree(tree, copy)
    rng = random.Random(5)
    flip_bit(str(copy / "d0" / "s0" / "file0.bin"), rng)
    truncate(str(copy / "d1" / "s1" / "file1.bin"), rng)
    os.remove(copy / "d2" / "s2" / "file2.bin")
    write(copy / "extra.txt", b"x")
    return copy, {"silent_corruption": {"d0/s0/file0.bin"}, "truncated": {"d1/s1/file1.bin"},
                  "missing": {"d2/s2/file2.bin"}, "extra": {"extra.txt"}}


@pytest.mark.parametrize("fmt", ["w:gz", "w:xz", "zip"])
def test_streamed_archive_finds_every_fault(tree: Path, tmp_path: Path, fmt: str) -> None:
    m = scan(tree)
    copy, want = _tamper_copy(tree, tmp_path)
    dest = tmp_path / ("bad.zip" if fmt == "zip" else "bad.tar")
    cm = scan(copy)
    write_zip(copy, cm, dest) if fmt == "zip" else write_tar(copy, cm, dest, mode=fmt)
    r = verify_archive(m, dest)
    for kind, paths in want.items():
        assert r.paths(kind) == paths, kind
    assert len(r.diffs) == 4


def test_bit_flip_inside_plain_tar_member(tree: Path, tmp_path: Path) -> None:
    m = scan(tree)
    dest = tmp_path / "plain.tar"
    write_tar(tree, m, dest, mode="w")
    with tarfile.open(dest) as tf:
        member = tf.getmember("office/d3/s0/file4.bin")
        offset = member.offset_data + 10
    with open(dest, "r+b") as f:
        f.seek(offset)
        b = f.read(1)[0]
        f.seek(offset)
        f.write(bytes([b ^ 0x10]))
    r = verify_archive(m, dest)
    assert r.paths("silent_corruption") == {"d3/s0/file4.bin"}


def test_bit_flip_inside_stored_zip_member_hits_crc(tree: Path, tmp_path: Path) -> None:
    m = scan(tree)
    dest = tmp_path / "stored.zip"
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_STORED) as zf:
        for e in m.files():
            zf.write(tree.joinpath(*e.path.split("/")), "office/" + e.path)
    with zipfile.ZipFile(dest) as zf:
        info = zf.getinfo("office/d2/s2/file1.bin")
        offset = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra) + 5
    with open(dest, "r+b") as f:
        f.seek(offset)
        b = f.read(1)[0]
        f.seek(offset)
        f.write(bytes([b ^ 0x01]))
    r = verify_archive(m, dest)
    assert r.paths("unreadable") == {"d2/s2/file1.bin"}
    assert "CRC" in r.diffs[0].detail
    assert r.paths("missing") == set()  # reported once, as unreadable


def _member_offsets(path: Path, name: str) -> tuple[int, int]:
    with tarfile.open(path) as tf:
        m = tf.getmember(name)
        return m.offset, m.offset_data


@pytest.mark.parametrize("cut", ["tar-in-data", "tar-at-header", "tar-in-padding", "gz", "bz2", "xz", "zip"])
def test_truncated_archive_reports_archive_error(tree: Path, tmp_path: Path, cut: str) -> None:
    m = scan(tree)
    fmt = {"gz": "w:gz", "bz2": "w:bz2", "xz": "w:xz"}.get(cut, "w")
    dest = tmp_path / f"cut-{cut}.bin"
    write_zip(tree, m, dest) if cut == "zip" else write_tar(tree, m, dest, mode=fmt)
    data = dest.read_bytes()
    if cut == "tar-in-data":  # inside a middle member's data
        size = len(data[: _member_offsets(dest, "office/d2/s0/file2.bin")[1] + 100])
    elif cut == "tar-at-header":  # exactly where a middle member's header starts
        size = _member_offsets(dest, "office/d2/s0/file2.bin")[0]
    elif cut == "tar-in-padding":  # after the last member, before the end-of-archive block
        with tarfile.open(dest) as tf:
            last = tf.getmembers()[-1]
        size = last.offset_data + last.size
    else:
        size = len(data) // 2
    dest.write_bytes(data[:size])
    r = verify_archive(m, dest)
    assert r.counts().get("archive_error") == 1, r.diffs[:3]
    if cut != "tar-in-padding":
        assert r.counts().get("missing", 0) > 0


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("office/a.txt", False), ("./office/a.txt", False), ("a/../b.txt", False), ("a/./b", False),
        ("../evil.txt", True), ("a/../../evil.txt", True), ("..\\..\\evil.txt", True),
        ("/etc/passwd", True), ("\\Windows\\x.dll", True), ("C:/x.bat", True), ("c:x.bat", True),
        ("ok\x00.txt", True),
    ],
)
def test_unsafe_member_reason(name: str, bad: bool) -> None:
    assert (unsafe_member_reason(name) is not None) == bad


def test_zip_slip_archive_flagged_and_never_extracted(tree: Path, tmp_path: Path) -> None:
    m = scan(tree)
    before = sorted(os.listdir(tmp_path))
    bad = write_evil_zip(tmp_path / "evil.zip", extra_slip=5)
    r = verify_archive(m, tmp_path / "evil.zip", partial=True)
    assert r.paths("dangerous") == set(bad)
    assert sorted(os.listdir(tmp_path)) == sorted([*before, "evil.zip"])  # nothing written
    assert any(i.code == "MH002" for i in r.issues)  # Report.docx vs report.docx


def test_tar_escaping_links_flagged(tree: Path, tmp_path: Path) -> None:
    names = write_evil_tar(tmp_path / "evil.tar.gz")
    r = verify_archive(scan(tree), tmp_path / "evil.tar.gz", partial=True)
    assert r.paths("dangerous") == set(names)


def test_safe_relative_symlink_member_is_fine(tree: Path, tmp_path: Path) -> None:
    dest = tmp_path / "l.tar"
    with tarfile.open(dest, "w") as tf:
        ti = tarfile.TarInfo("office/d0/link")
        ti.type, ti.linkname = tarfile.SYMTYPE, "s0/file0.bin"
        tf.addfile(ti)
    r = verify_archive(scan(tree), dest, partial=True, strip=1)
    assert r.paths("dangerous") == set()
    assert r.paths("extra") == {"d0/link"}


def test_duplicate_members_flagged(tree: Path, tmp_path: Path) -> None:
    dest = tmp_path / "dup.tar"
    with tarfile.open(dest, "w") as tf:
        for body in (b"one", b"two"):
            ti = tarfile.TarInfo("top.txt")
            ti.size = len(body)
            tf.addfile(ti, io.BytesIO(body))
    r = verify_archive(scan(tree), dest, partial=True, strip=0)
    assert any(i.code == "MH006" for i in r.issues)
