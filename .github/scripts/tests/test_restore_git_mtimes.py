import importlib.util
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "restore-git-mtimes.py"
SPEC = importlib.util.spec_from_file_location("restore_git_mtimes", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(cwd), *args], text=True
    ).strip()


def commit_all(repo: Path, msg: str) -> str:
    git(repo, "add", "-A")
    git(
        repo,
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.org",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        msg,
    )
    return git(repo, "rev-parse", "HEAD")


class RestoreGitMtimesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.origin = self.tmp / "origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q", "-b", "main")

        (self.origin / "pkg_a").mkdir()
        (self.origin / "pkg_a" / "a.go").write_text("package a\n")
        (self.origin / "pkg_b" / "nested").mkdir(parents=True)
        (self.origin / "pkg_b" / "nested" / "b.go").write_text("package nested\n")
        (self.origin / "spaced dir").mkdir()
        (self.origin / "spaced dir" / "file name.txt").write_text("hello\n")
        os.symlink("../pkg_a/a.go", self.origin / "pkg_b" / "link.go")
        os.symlink("does-not-exist", self.origin / "pkg_b" / "broken-link")
        self.c1 = commit_all(self.origin, "initial")

        (self.origin / "pkg_a" / "a.go").write_text("package a\n// changed\n")
        self.c2 = commit_all(self.origin, "edit pkg_a only")

    def _clone(self, name: str, rev: str, depth: int | None = None) -> Path:
        dst = self.tmp / name
        cmd = ["git", "clone", "-q"]
        if depth is not None:
            cmd.extend(["--depth", str(depth), f"file://{self.origin}"])
        else:
            cmd.append(str(self.origin))
        cmd.append(str(dst))
        subprocess.check_call(cmd)
        if depth is None:
            git(dst, "checkout", "-q", rev)
        return dst

    def test_deterministic_across_fresh_checkouts_and_shallow_clone(self):
        r1 = self._clone("r1", self.c2)
        time.sleep(0.05)
        r2 = self._clone("r2", self.c2, depth=1)

        # Before restore, fresh checkouts have different mtimes.
        self.assertNotEqual(
            (r1 / "pkg_b" / "nested" / "b.go").stat().st_mtime_ns,
            (r2 / "pkg_b" / "nested" / "b.go").stat().st_mtime_ns,
        )

        MOD.restore_mtimes(r1)
        MOD.restore_mtimes(r2)

        for rel in (
            "pkg_a/a.go",
            "pkg_a",
            "pkg_b/nested/b.go",
            "pkg_b/nested",
            "pkg_b",
            "spaced dir/file name.txt",
            "spaced dir",
            "pkg_b/link.go",
            "pkg_b/broken-link",
        ):
            s1 = os.lstat(r1 / rel)
            s2 = os.lstat(r2 / rel)
            self.assertEqual(s1.st_mtime_ns, s2.st_mtime_ns, rel)
            self.assertGreaterEqual(s1.st_mtime, MOD.BASE_EPOCH, rel)
            self.assertLess(s1.st_mtime, MOD.BASE_EPOCH + MOD.EPOCH_SPAN, rel)

    def test_unchanged_subtree_stable_across_commits_while_changed_moves(self):
        r1 = self._clone("base", self.c1)
        r2 = self._clone("head", self.c2)
        MOD.restore_mtimes(r1)
        MOD.restore_mtimes(r2)

        # Unchanged files and directories keep identical mtimes.
        for rel in ("pkg_b/nested/b.go", "pkg_b/nested", "pkg_b", "spaced dir/file name.txt"):
            self.assertEqual(
                os.lstat(r1 / rel).st_mtime_ns,
                os.lstat(r2 / rel).st_mtime_ns,
                rel,
            )

        # Changed file and its parent directory get new mtimes.
        for rel in ("pkg_a/a.go", "pkg_a"):
            self.assertNotEqual(
                os.lstat(r1 / rel).st_mtime_ns,
                os.lstat(r2 / rel).st_mtime_ns,
                rel,
            )

    def test_symlink_does_not_mutate_external_target(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("keep my mtime\n")
        sentinel_ns = 1_700_000_000_123_456_789
        os.utime(outside, ns=(sentinel_ns, sentinel_ns))

        repo = self._clone("sym", self.c2)
        os.symlink(str(outside), repo / "ext-link")
        commit_all(repo, "add external symlink")

        MOD.restore_mtimes(repo)

        # External target is untouched; symlink itself is stamped if supported.
        self.assertEqual(outside.stat().st_mtime_ns, sentinel_ns)
        if os.utime in os.supports_follow_symlinks:
            link_mtime = os.lstat(repo / "ext-link").st_mtime
            self.assertGreaterEqual(link_mtime, MOD.BASE_EPOCH)
            self.assertLess(link_mtime, MOD.BASE_EPOCH + MOD.EPOCH_SPAN)

    def test_dirty_files_and_their_directories_are_not_backdated(self):
        repo = self._clone("dirty", self.c2)
        sentinel_ns = 1_700_123_456_000_000_000
        modified = repo / "pkg_a" / "a.go"
        modified.write_text("package a\n// local uncommitted edit\n")
        os.utime(modified, ns=(sentinel_ns, sentinel_ns))
        os.utime(repo / "pkg_a", ns=(sentinel_ns, sentinel_ns))

        untracked_dir = repo / "pkg_b" / "nested"
        (untracked_dir / "untracked.tmp").write_text("tmp\n")
        os.utime(untracked_dir, ns=(sentinel_ns, sentinel_ns))
        os.utime(repo / "pkg_b", ns=(sentinel_ns, sentinel_ns))

        MOD.restore_mtimes(repo)

        # Dirty file and dirty ancestor directories keep their real mtime.
        self.assertEqual(modified.stat().st_mtime_ns, sentinel_ns)
        self.assertEqual((repo / "pkg_a").stat().st_mtime_ns, sentinel_ns)
        self.assertEqual(untracked_dir.stat().st_mtime_ns, sentinel_ns)
        self.assertEqual((repo / "pkg_b").stat().st_mtime_ns, sentinel_ns)

        # Clean sibling tree is still stamped deterministically.
        clean_file = repo / "spaced dir" / "file name.txt"
        self.assertGreaterEqual(clean_file.stat().st_mtime, MOD.BASE_EPOCH)
        self.assertLess(clean_file.stat().st_mtime, MOD.BASE_EPOCH + MOD.EPOCH_SPAN)

    def test_index_stays_clean_after_restore(self):
        repo = self._clone("clean", self.c2)
        MOD.restore_mtimes(repo)
        self.assertEqual(git(repo, "status", "--porcelain"), "")
        # diff-files should report zero stat-dirty paths after update-index --refresh.
        self.assertEqual(git(repo, "diff-files"), "")


if __name__ == "__main__":
    unittest.main()
