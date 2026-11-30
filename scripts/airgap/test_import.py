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


def stage(media: Path, generation: int) -> tuple[dict[str, Any], Path]:
    objects = {}
    for name in ["TCB", "QE", "PCK", "root"]:
        raw = (name + str(generation)).encode()
        pin = hashlib.sha256(raw).hexdigest()
        (media / "objects" / pin).write_bytes(raw)
        objects[name] = {"sha256": pin}
    m = {
        "generation": generation,
        "target": "test",
        "expiresAt": "2030-01-02T00:00:00Z",
        "objects": objects,
    }
    raw = json.dumps(m).encode()
    pin = hashlib.sha256(raw).hexdigest()
    (media / "snapshots" / f"{pin}.json").write_bytes(raw)
    (media / "snapshots" / f"{pin}.sig").write_bytes(b"s" * 64)
    selection = {"generation": generation, "sha256": pin}
    (media / "active").write_text(json.dumps(selection))
    return selection, media / "objects" / objects["QE"]["sha256"]


class ImportTest(unittest.TestCase):
    def test_refresh(self) -> None:
        with TemporaryDirectory() as temp:
            tmp = Path(temp)
            state, media, store = [tmp / name for name in ["state", "media", "served"]]
            state.mkdir()
            for root in [media, store]:
                (root / "objects").mkdir(parents=True)
                (root / "snapshots").mkdir()
            (state / "profile.json").write_text('{"target":"test"}')
            clock = state / "site-time"
            clock.write_text(FIXED_CLOCK)
            clock.chmod(0o755)
            verifier = tmp / "c8s"
            verifier.write_text(
                '#!/bin/sh\nread -r clock || test -n "$clock"\ntest "$clock" = \'2029-01-01T00:00:00+00:00\'\n'
            )
            verifier.chmod(0o755)
            env = os.environ | {
                "PATH": f"{tmp}:{os.environ['PATH']}",
                "C8S_SITE_STATE": str(state),
                "REQUEST_METHOD": "GET",
                "HTTP_X_C8S_CHALLENGE": CHALLENGE,
            }

            def run_import() -> int:
                return subprocess.run([IMPORT, media, state, store], check=False, env=env).returncode

            def served() -> bytes:
                return subprocess.check_output([ACTIVE], env=env)

            def selected() -> dict[str, Any]:
                return json.loads((state / "active").read_bytes())

            a, _ = stage(media, 1)
            self.assertEqual(run_import(), 0)
            b, obj = stage(media, 2)
            obj.write_bytes(b"changed")
            self.assertNotEqual(run_import(), 0)
            self.assertEqual(selected(), a)
            stage(media, 2)
            self.assertEqual(run_import(), 0)
            stage(media, 1)
            self.assertNotEqual(run_import(), 0)
            self.assertEqual(selected(), b)
            response = served().decode()
            self.assertIn(CHALLENGE, response)
            self.assertIn(b["sha256"], response)

            # A selection that site clients cannot decode must not become active.
            c, _ = stage(media, 3)
            (media / "active").write_bytes(json.dumps(c).encode("utf-16"))
            self.assertNotEqual(run_import(), 0)
            self.assertEqual(selected(), b)

            # The site clock passes the candidate's expiry after its objects are published.
            c, _ = stage(media, 3)
            read_once = tmp / "clock-read"
            clock.write_text(
                f'#!/bin/sh\nif [ -e "{read_once}" ]; then echo 2031-01-01T00:00:00Z; exit; fi\n'
                f': > "{read_once}"\necho 2029-01-01T00:00:00Z\n'
            )
            self.assertNotEqual(run_import(), 0)
            self.assertTrue((store / "snapshots" / f"{c['sha256']}.json").exists())
            self.assertEqual(selected(), b)
            self.assertIn(b["sha256"], served().decode())
            clock.write_text(FIXED_CLOCK)

            verifier.write_text("#!/bin/sh\nexit 1\n")
            self.assertNotEqual(run_import(), 0)
            clock.unlink()
            self.assertIn(b"503 Service Unavailable", served())
            self.assertEqual(selected(), b)


if __name__ == "__main__":
    unittest.main()
