import json
import os
import runpy
import shutil
import subprocess
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from site_verifier import digest

REPO = Path(__file__).resolve().parents[2]
BUILD = runpy.run_path(str(Path(__file__).with_name("guest-profile")))["build"]
STOCK_SERVICE = b"connected stock service"
CONFIG = (
    '[server]\nbind = "0.0.0.0:8400"\n[attestation]\nplatforms=["tdx"]\n'
    'tdx_quote_method="configfs"\n[verify.site]\n'
    'generation="/run/attestation-api/generation.json"\nlocal_gpu_verification = true\n'
)
GPU_LINE = "local_gpu_verification = true"
GPU_LINE_IN_STRING = f'[token]\nissuer = """\n{GPU_LINE}\n"""\n'
REJECTED_CONFIGS = (
    CONFIG.replace("/run/attestation-api/generation.json", "/etc/c8s-site/generation.json"),
    CONFIG.split("[verify.site]")[0],
    CONFIG + 'profile="/etc/c8s-site/profile.json"\n',
    CONFIG.replace("0.0.0.0:8400", r"0.0.0.0\u003a8400"),
    CONFIG.replace('bind = "', 'bind= "') + '[token]\nissuer="""\nbind = "0.0.0.0:8400"\n"""\n',
    CONFIG + '[token]\nissuer="""\nbind = "0X0Y0Z0:8400"\n"""\n',
    CONFIG + "[certs]\nprefetch_nras_jwks=false\n",
    CONFIG.replace("0.0.0.0:8400", "0.0.0.0:9999") + '[auth]\nbind="0.0.0.0:8400"\n',
)
REJECTED_GPU_VERIFICATION = (
    (CONFIG.replace(f"{GPU_LINE}\n", ""), "verify.site requires exactly"),
    (CONFIG.replace(GPU_LINE, "local_gpu_verification = false"), "verify.site requires exactly"),
    (CONFIG.replace(GPU_LINE, 'local_gpu_verification = "true"'), "verify.site requires exactly"),
    (CONFIG.replace(GPU_LINE, "local_gpu_verification=true"), f"exact line {GPU_LINE}"),
    (CONFIG.replace(GPU_LINE, "local_gpu_verification=true") + GPU_LINE_IN_STRING, f"exact line {GPU_LINE}"),
)


def refused_final_configs(role: str, narrowed: str) -> tuple[tuple[str, bytes], ...]:
    if role == "worker":
        return ((narrowed.replace(GPU_LINE, "local_gpu_verification = false"), b"verify.site requires exactly"),)
    return (
        (narrowed.replace(GPU_LINE, "local_gpu_verification=true"), f"exact line {GPU_LINE} once".encode()),
        (narrowed + GPU_LINE_IN_STRING, f"exact line {GPU_LINE} once".encode()),
    )


def write_executable(path: Path, script: str) -> None:
    path.write_text(script)
    path.chmod(0o755)


def write_site(site: Path) -> None:
    (site / "registry-ca.pem").write_text("fixture")
    target = {
        "gpuUEIDs": [f"enrolled-{n}" for n in range(8)],
        "registry": "registry.site:5000",
        "dnsIPv4": "10.0.0.53",
        "ntpIPv4": "10.0.0.123",
    }
    (site / "target.json").write_text(json.dumps(target))


def write_candidate_verifiers(verifiers: Path) -> dict[str, str]:
    verifiers.mkdir()
    shutil.copy("/bin/true", verifiers / "ta")
    shutil.copy("/bin/false", verifiers / "worker")
    return {file.name: digest(file) for file in verifiers.iterdir()}


def write_guest_root(root: Path, extra: Path, marker: str) -> Path:
    shutil.copytree(extra, root)
    (root / marker).parent.mkdir(parents=True)
    (root / marker).touch()
    binary = root / "usr/local/bin/attestation-api"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(STOCK_SERVICE)
    return binary


def run_finalizer(profile: Path, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([profile / "mkosi.finalize"], env=env, capture_output=True)


def fake_confos(directory: Path) -> Path:
    confos = directory / "confos"
    (confos / "bin").mkdir(parents=True)
    write_executable(confos / "bin/confos", '#!/bin/sh\nprintf "%s\\n" "$@" > args\n')
    (confos / "kernel").mkdir()
    (confos / "kernel/version").write_text("LINUX_VERSION=fixture\n")
    kernel = confos / "output/kernel/build/linux-fixture"
    kernel.mkdir(parents=True)
    shutil.copy(REPO / "images/node-guest/kernel/c8s.config", kernel / ".config")
    (confos / "output/kernel/manifest.json").touch()
    write_executable(confos / "bin/confos-fetch-gpu", "#!/bin/sh\nmkdir -p mkosi/base/mkosi.local/mkosi.extra\n")
    return confos


class GuestProfileTest(unittest.TestCase):
    def setUp(self):
        self.site = Path(self.enterContext(TemporaryDirectory()))
        self.output = self.site / "site-offline"
        self.verifiers = self.site / "candidate"
        self.approval = self.site / "approved.json"
        self.profile = self.site / "mkosi.profiles/site-offline"

    def build(self):
        BUILD(self.site, self.output, self.verifiers, self.approval)

    def test_site_only(self):
        write_site(self.site)
        self.hashes = write_candidate_verifiers(self.verifiers)
        self.approval.write_text(json.dumps(self.hashes))
        self.assert_rejects_configs()
        (self.site / "attestation-api.toml").write_text(CONFIG)
        self.assert_rejects_gpu_assignments()
        self.assert_rejects_unapproved_verifier()
        self.build()
        self.assert_profile_contents(self.output / "mkosi.extra/etc")
        self.check_build_entry_points(self.site, self.output)
        self.profile.parent.mkdir()
        self.output.rename(self.profile)
        self.check_finalizer("ta", "etc/systemd/system/ta.service", "images/ta-guest/ta/mkosi.finalize")
        self.check_finalizer("worker", "usr/lib/c8s/worker-image", "images/node-guest/worker/mkosi.finalize")

    def assert_rejects_configs(self):
        for rejected in REJECTED_CONFIGS:
            with self.subTest(rejected=rejected):
                (self.site / "attestation-api.toml").write_text(rejected)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertFalse(self.output.exists())
        for rejected, message in REJECTED_GPU_VERIFICATION:
            with self.subTest(rejected=rejected):
                (self.site / "attestation-api.toml").write_text(rejected)
                with self.assertRaisesRegex(ValueError, message):
                    self.build()
                self.assertFalse(self.output.exists())

    def assert_rejects_gpu_assignments(self):
        target = json.loads((self.site / "target.json").read_text())
        enrolled = target["gpuUEIDs"]
        unenrolled = {key: target[key] for key in target if key != "gpuUEIDs"}
        rejected_assignments = (
            None,
            {"ueid": enrolled[0]},
            enrolled[:7],
            enrolled[:7] + enrolled[:1],
            enrolled[:7] + [" "],
        )
        for rejected in rejected_assignments:
            with self.subTest(gpuUEIDs=rejected):
                listed = unenrolled if rejected is None else unenrolled | {"gpuUEIDs": rejected}
                (self.site / "target.json").write_text(json.dumps(listed))
                with self.assertRaisesRegex(ValueError, "eight distinct assigned GPU evidence UEIDs"):
                    self.build()
                self.assertFalse(self.output.exists())
        (self.site / "target.json").write_text(json.dumps(target))

    def assert_rejects_unapproved_verifier(self):
        self.approval.write_text(json.dumps(self.hashes | {"ta": "0" * 64}))
        with self.assertRaisesRegex(ValueError, "ta verifier differs"):
            self.build()
        self.assertFalse(self.output.exists())
        self.approval.write_text(json.dumps(self.hashes))

    def assert_profile_contents(self, etc):
        self.assertEqual(json.loads((etc / "c8s-site/gpu-ueids.json").read_text()),
                         [f"enrolled-{n}" for n in range(8)])
        dns = (etc / "systemd/resolved.conf.d/90-site.conf").read_text()
        self.assertIn("DNS=\nDNS=10.0.0.53\n", dns)
        self.assertIn("FallbackDNS=\n", dns)
        self.assertIn("NTP=\nNTP=10.0.0.123\nFallbackNTP=\n", (etc / "systemd/timesyncd.conf.d/90-site.conf").read_text())
        registry = tomllib.loads((etc / "containerd/certs.d/_default/hosts.toml").read_text())
        self.assertEqual(registry["server"], "https://registry.site:5000")
        self.assertEqual(registry["capabilities"], ["pull", "resolve"])

    def check_finalizer(self, role, marker, finalizer):
        with self.subTest(role=role):
            root = self.site / role
            binary = write_guest_root(root, self.profile / "mkosi.extra", marker)
            env = os.environ | {"BUILDROOT": str(root), "SRCDIR": str(self.site)}
            config = root / "etc/attestation-api/config.toml"
            self.assertIn(b"expected server.bind", run_finalizer(self.profile, env).stderr)
            subprocess.run([REPO / finalizer], env=env, check=True)
            narrowed = config.read_text()
            self.assert_rejects_substituted_candidate(role, binary, env)
            self.assertEqual(config.read_text(), narrowed)
            self.assert_refuses_final_configs(role, config, narrowed, env)
            self.assert_installs_approved(role, root, env)
            self.assertIn(b"matches the pinned connected verifier", run_finalizer(self.profile, env).stderr)

    def assert_refuses_final_configs(self, role, config, narrowed, env):
        for refused, message in refused_final_configs(role, narrowed):
            config.write_text(refused)
            self.assertIn(message, run_finalizer(self.profile, env).stderr)
        config.write_text(narrowed)

    def assert_rejects_substituted_candidate(self, role, binary, env):
        candidate = self.profile / "verifiers" / role
        candidate.write_bytes(b"substituted after preparation")
        self.assertIn(b"differs from the site-approved SHA-256", run_finalizer(self.profile, env).stderr)
        self.assertEqual(binary.read_bytes(), STOCK_SERVICE)
        shutil.copyfile(self.verifiers / role, candidate)

    def assert_installs_approved(self, role, root, env):
        binary = root / "usr/local/bin/attestation-api"
        result = run_finalizer(self.profile, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(digest(binary), self.hashes[role])
        config = tomllib.loads((root / "etc/attestation-api/config.toml").read_text())
        self.assertIs(config["verify"]["site"]["local_gpu_verification"], role == "worker")
        unit = root /"etc/systemd/system/gpu-cc-enforce.service.d/90-enrollment.conf"
        self.assertEqual(unit.exists(), role == "worker")
        if role == "worker":
            self.assertIn("Environment=GPU_CC_ENROLLMENT=/etc/c8s-site/gpu-ueids.json", unit.read_text())
        self.assertEqual(subprocess.run([binary]).returncode, 0 if role == "ta" else 1)

    def check_build_entry_points(self, directory, profile):
        confos = fake_confos(directory)
        env = os.environ | {
            "C8S_REF": "fixture",
            "C8S_PLATFORM": "tdx",
            "CONFOS_DIR": str(confos),
            "C8S_SITE_PROFILE": str(profile),
        }
        for role in ("ta-guest", "node-guest"):
            subprocess.run([REPO / "images" / role / "build"], env=env, check=True, capture_output=True)
            args = (confos / "args").read_text().splitlines()
            self.assertEqual(args[0], "build")
            self.assertEqual(args[args.index("--platform") + 1], "tdx")
            sources = [args[i + 1] for i, arg in enumerate(args) if arg == "--profile-dir"]
            self.assertEqual(sources[-1], str(profile))

        env.pop("C8S_SITE_PROFILE")
        subprocess.run([REPO / "images/ta-guest/build"], env=env, check=True)
        args = (confos / "args").read_text().splitlines()
        self.assertEqual(args[args.index("--platform") + 1], "both")
        self.assertNotIn(str(profile), args)


if __name__ == "__main__":
    unittest.main()
