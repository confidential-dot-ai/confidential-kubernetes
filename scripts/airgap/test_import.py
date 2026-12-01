"""Selection durability checks on a trusted workstation with a stand-in vendor verifier."""

import hashlib
import json
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

IMPORT = Path(__file__).with_name("import-intel")
ACTIVE = Path(__file__).with_name("active.cgi")
CHALLENGE = "a" * 64
FIXED_CLOCK = "#!/bin/sh\necho 2029-01-01T00:00:00Z\n"


VERIFIER = (
    "#!/bin/sh\n"
    'read -r clock || test -n "$clock"\n'
    "test \"$clock\" = '2029-01-01T00:00:00+00:00'\n"
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_executable(path: Path, script: str) -> None:
    path.write_text(script)
    path.chmod(0o755)


def stage(media: Path, generation: int) -> tuple[dict[str, Any], Path]:
    objects = {}
    for name in ["TCB", "QE", "PCK", "root"]:
        raw = (name + str(generation)).encode()
        pin = digest(raw)
        (media / "objects" / pin).write_bytes(raw)
        objects[name] = {"sha256": pin}
    manifest = {
        "generation": generation,
        "target": "test",
        "expiresAt": "2030-01-02T00:00:00Z",
        "objects": objects,
    }
    raw = json.dumps(manifest).encode()
    pin = digest(raw)
    (media / "snapshots" / f"{pin}.json").write_bytes(raw)
    (media / "snapshots" / f"{pin}.sig").write_bytes(b"s" * 64)
    selection = {"generation": generation, "sha256": pin}
    (media / "active").write_text(json.dumps(selection))
    return selection, media / "objects" / objects["QE"]["sha256"]


class ImportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        self.state = self.tmp / "state"
        self.media = self.tmp / "media"
        self.store = self.tmp / "served"
        self.make_directories()
        (self.state / "profile.json").write_text('{"target":"test"}')
        self.clock = self.state / "site-time"
        write_executable(self.clock, FIXED_CLOCK)
        self.verifier = self.tmp / "c8s"
        write_executable(self.verifier, VERIFIER)
        self.env = os.environ | {
            "PATH": f"{self.tmp}:{os.environ['PATH']}",
            "C8S_SITE_STATE": str(self.state),
            "REQUEST_METHOD": "GET",
            "HTTP_X_C8S_CHALLENGE": CHALLENGE,
        }

    def make_directories(self) -> None:
        self.state.mkdir()
        for root in [self.media, self.store]:
            (root / "objects").mkdir(parents=True)
            (root / "snapshots").mkdir()

    def run_import(self) -> int:
        command = [IMPORT, self.media, self.state, self.store]
        return subprocess.run(command, check=False, env=self.env).returncode

    def served(self) -> bytes:
        return subprocess.check_output([ACTIVE], env=self.env)

    def selected(self) -> dict[str, Any]:
        return json.loads((self.state / "active").read_bytes())

    def test_refresh(self) -> None:
        a, _ = stage(self.media, 1)
        self.assertEqual(self.run_import(), 0)
        b, obj = stage(self.media, 2)
        obj.write_bytes(b"changed")
        self.assertNotEqual(self.run_import(), 0)
        self.assertEqual(self.selected(), a)
        stage(self.media, 2)
        self.assertEqual(self.run_import(), 0)
        stage(self.media, 1)
        self.assertNotEqual(self.run_import(), 0)
        self.assertEqual(self.selected(), b)
        response = self.served().decode()
        self.assertIn(CHALLENGE, response)
        self.assertIn(b["sha256"], response)

        # A selection that site clients cannot decode must not become active.
        c, _ = stage(self.media, 3)
        (self.media / "active").write_bytes(json.dumps(c).encode("utf-16"))
        self.assertNotEqual(self.run_import(), 0)
        self.assertEqual(self.selected(), b)

        # The site clock passes the candidate's expiry after its objects are published.
        c, _ = stage(self.media, 3)
        read_once = self.tmp / "clock-read"
        write_executable(
            self.clock,
            f'#!/bin/sh\nif [ -e "{read_once}" ]; then echo 2031-01-01T00:00:00Z; exit; fi\n'
            f': > "{read_once}"\necho 2029-01-01T00:00:00Z\n',
        )
        self.assertNotEqual(self.run_import(), 0)
        self.assertTrue((self.store / "snapshots" / f"{c['sha256']}.json").exists())
        self.assertEqual(self.selected(), b)
        self.assertIn(b["sha256"], self.served().decode())
        write_executable(self.clock, FIXED_CLOCK)

        write_executable(self.verifier, "#!/bin/sh\nexit 1\n")
        self.assertNotEqual(self.run_import(), 0)
        self.clock.unlink()
        self.assertIn(b"503 Service Unavailable", self.served())
        self.assertEqual(self.selected(), b)


if __name__ == "__main__":
    unittest.main()
