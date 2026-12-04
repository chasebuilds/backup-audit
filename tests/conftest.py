from __future__ import annotations

import os
from pathlib import Path

import pytest

from backup_audit.manifest import os_path

T0 = 1_750_000_000 * 10**9  # fixed mtime for deterministic trees


def write(path: Path, data: bytes, mtime_ns: int = T0) -> Path:
    p = os_path(path, force=True)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.utime(p, ns=(mtime_ns, mtime_ns))
    return path


def distinct_names(folder: Path, a: str, b: str) -> bool:
    """True if the filesystem kept both names as separate files."""
    names = set(os.listdir(os_path(folder, force=True)))
    return a in names and b in names and a != b


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """3 levels x 4 folders x 5 files, deterministic content."""
    root = tmp_path / "src"
    for a in range(4):
        for b in range(3):
            for f in range(5):
                rel = Path(f"d{a}") / f"s{b}" / f"file{f}.bin"
                write(root / rel, f"{a}-{b}-{f}-".encode() * (50 + 7 * f))
    write(root / "top.txt", b"root level file\n")
    return root


@pytest.fixture
def can_symlink(tmp_path: Path) -> None:
    probe = tmp_path / "_probe_link"
    try:
        os.symlink(tmp_path, probe, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is not permitted here (common on Windows without developer mode)")
    os.remove(probe) if os.name != "nt" else os.rmdir(probe)
