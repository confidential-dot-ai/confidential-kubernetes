#!/usr/bin/env python3
"""Install the site's approved role-specific attestation service before mkosi measures the guest."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any


def quotes_tdx_through_configfs(attestation: dict[str, Any]) -> bool:
    return attestation["tdx_quote_method"] == "configfs" and attestation["platforms"] == ["tdx"]


def uses_measured_selected_tdx(verify: dict[str, Any]) -> bool:
    selected = {
        "helper": "/usr/local/bin/c8s",
        "profile": "/etc/c8s-site/profile.json",
    }
    return verify.get("selected_tdx") == selected and verify.get("warm") == []


def verify_config(conf: dict[str, Any], bind: str) -> None:
    if set(conf) - {"server", "auth", "nras", "token", "attestation", "verify"}:
        raise ValueError("unknown attestation service configuration section")
    if conf.get("server", {}).get("bind") != bind:
        raise ValueError(f"expected server.bind = {bind}")
    if not quotes_tdx_through_configfs(conf["attestation"]):
        raise ValueError("the site service must quote TDX through configfs for the Unix QGS socket")
    if not uses_measured_selected_tdx(conf.get("verify", {})):
        raise ValueError("verify requires the measured selected_tdx helper and profile, and warm = []")


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def is_approved_inventory(hashes: Any) -> bool:
    return (
        isinstance(hashes, dict)
        and set(hashes) == {"ta", "worker", "c8s"}
        and all(is_sha256_hex(value) for value in hashes.values())
    )


def expected_digests(approval: Path) -> dict[str, str]:
    hashes = json.loads(approval.read_bytes())
    if not is_approved_inventory(hashes):
        raise ValueError("expected approved c8s, ta and worker executable SHA-256 digests")
    return hashes


def copy_approved(
    source: Path,
    destination: Path,
    expected: str,
    mismatch: str,
) -> None:
    shutil.copyfile(source, destination)
    if digest(destination) != expected:
        raise ValueError(mismatch)


def image_role(root: Path) -> str:
    ta = (root / "etc/systemd/system/ta.service").is_file()
    worker = (root / "usr/lib/c8s/worker-image").is_file()
    if ta == worker:
        raise ValueError("the measured image must contain exactly one of the TA and worker profiles")
    return "ta" if ta else "worker"


def refuse_connected_verifier(installed: Path, role: str, expected: str) -> None:
    if digest(installed) == expected:
        raise ValueError(f"the {role} candidate matches the pinned connected verifier")


def install_approved(candidate: Path, installed: Path, expected: str) -> None:
    if digest(candidate) != expected:
        raise ValueError(f"{candidate.name} verifier differs from the site-approved SHA-256")
    copy_approved(
        candidate,
        installed,
        expected,
        f"final {installed.name} executable differs from the site-approved SHA-256",
    )
    installed.chmod(0o755)


def prints_selected_tdx_usage(result: subprocess.CompletedProcess[bytes]) -> bool:
    return result.returncode == 0 and b"c8s collateral selected-tdx PROFILE" in result.stdout


def probe_selected_tdx_helper(root: Path) -> None:
    check = subprocess.run(
        [
            "chroot",
            root,
            "/usr/local/bin/c8s",
            "collateral",
            "selected-tdx",
            "--help",
        ],
        capture_output=True,
        timeout=15,
        check=False,
    )
    if not prints_selected_tdx_usage(check):
        detail = check.stderr.decode(errors="replace").strip() or "unexpected CLI usage"
        raise ValueError(f"the measured c8s helper failed its in-guest collateral selected-tdx PROFILE probe: {detail}")


def write_gpu_enrollment_unit(root: Path) -> None:
    unit = root / "etc/systemd/system/gpu-cc-enforce.service.d/90-enrollment.conf"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Service]\nEnvironment=GPU_CC_ENROLLMENT=/etc/c8s-site/gpu-ueids.json\n")


def finalize(root: Path, profile: Path) -> None:
    role = image_role(root)
    hashes = expected_digests(profile / "approved-verifiers.json")
    binaries = root / "usr/local/bin"
    refuse_connected_verifier(binaries / "attestation-api", role, hashes[role])
    config = tomllib.loads((root / "etc/attestation-api/config.toml").read_text())
    verify_config(config, "127.0.0.1:8400")
    install_approved(profile / "verifiers" / role, binaries / "attestation-api", hashes[role])
    install_approved(profile / "verifiers" / "c8s", binaries / "c8s", hashes["c8s"])
    probe_selected_tdx_helper(root)
    if role == "worker":
        write_gpu_enrollment_unit(root)


if __name__ == "__main__":
    try:
        finalize(Path(os.environ["BUILDROOT"]), Path(os.environ["SRCDIR"]) / "mkosi.profiles/site-offline")
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as err:
        sys.exit(str(err))
