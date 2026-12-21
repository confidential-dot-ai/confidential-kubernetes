#!/usr/bin/env python3
"""Set deterministic, content-derived mtimes on clean tracked git entries.

Go's test cache hashes (size, mode, mtime, isDir) for every repository file or
directory a test opens or stats. Fresh checkouts stamp everything with the
current wall clock, invalidating cached test results across commits even for
unchanged packages. Deriving each entry's mtime from its git object SHA keeps
unchanged files and subtrees stable across checkouts, including fetch-depth: 1
clones, while staying years in the past (outside Go's 2s modTimeCutoff).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

# 2010-01-01T00:00:00Z .. 2020-01-01T00:00:00Z: positive, fits 32-bit time_t,
# and safely in the past so Go never rejects entries as too new to cache.
BASE_EPOCH = 1262304000
EPOCH_SPAN = 315532800


def sha_to_ns(sha: bytes) -> int:
    """Map a git object hex SHA to a deterministic nanosecond timestamp."""
    if len(sha) < 16:
        raise ValueError(f"git object SHA too short: {sha!r}")
    sec = BASE_EPOCH + (int(sha[:8], 16) % EPOCH_SPAN)
    nsec = int(sha[8:16], 16) % 1_000_000_000
    return sec * 1_000_000_000 + nsec


def _git_nul(repo: Path, *args: str) -> list[bytes]:
    out = subprocess.check_output(["git", "-C", os.fspath(repo), *args])
    if not out:
        return []
    return [entry for entry in out.split(b"\0") if entry]


def _dirty_skip_set(repo: Path) -> set[bytes]:
    """Return tracked/untracked dirty paths and all their ancestor dirs."""
    skip: set[bytes] = set()
    dirty = _git_nul(repo, "diff-index", "--name-only", "-z", "HEAD")
    dirty.extend(_git_nul(repo, "ls-files", "--others", "--exclude-standard", "-z"))
    for rel in dirty:
        skip.add(rel)
        parts = rel.split(b"/")
        for i in range(1, len(parts)):
            skip.add(b"/".join(parts[:i]))
    return skip


def restore_mtimes(repo: Path) -> tuple[int, int]:
    """Restore mtimes for clean blobs and trees in repo. Returns (blobs, trees)."""
    repo_bytes = os.fsencode(repo)
    skip = _dirty_skip_set(repo)
    supports_nofollow = os.utime in os.supports_follow_symlinks

    blobs: list[tuple[bytes, bytes, int]] = []
    trees: list[tuple[bytes, int]] = []

    for entry in _git_nul(repo, "ls-tree", "-r", "-t", "-z", "HEAD"):
        meta, sep, rel = entry.partition(b"\t")
        if not sep:
            continue
        fields = meta.split(b" ")
        if len(fields) != 3:
            continue
        mode, obj_type, sha = fields
        if rel in skip:
            continue
        ns = sha_to_ns(sha)
        if obj_type == b"blob":
            blobs.append((mode, rel, ns))
        elif obj_type == b"tree":
            trees.append((rel, ns))

    blob_count = 0
    for mode, rel, ns in blobs:
        full = os.path.join(repo_bytes, rel)
        if not os.path.lexists(full):
            continue
        if supports_nofollow:
            os.utime(full, ns=(ns, ns), follow_symlinks=False)
            blob_count += 1
        elif mode != b"120000" and not os.path.islink(full):
            os.utime(full, ns=(ns, ns))
            blob_count += 1

    # Deepest directories first so parent mtimes are always stamped last.
    trees.sort(key=lambda item: (-item[0].count(b"/"), item[0]))
    tree_count = 0
    for rel, ns in trees:
        full = os.path.join(repo_bytes, rel)
        if os.path.islink(full) or not os.path.isdir(full):
            continue
        os.utime(full, ns=(ns, ns))
        tree_count += 1

    # Refresh the git index stat cache so later git status/diff calls stay fast.
    subprocess.run(
        ["git", "-C", os.fspath(repo), "update-index", "-q", "--refresh"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return blob_count, tree_count


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1:
        print("usage: restore-git-mtimes.py [repo-dir]", file=sys.stderr)
        return 2
    repo = Path(args[0]) if args else Path(".")
    restore_mtimes(repo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
