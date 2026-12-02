#!/usr/bin/env python3
"""Install the site's approved role-specific attestation service before mkosi measures the guest."""

import hashlib
import json
import os
import re
import shutil
import sys
import tomllib
from pathlib import Path
from typing import Any

LOCAL_GPU_VERIFICATION = "local_gpu_verification = true"


def quotes_tdx_through_configfs(attestation: dict[str, Any]) -> bool:
    return attestation["tdx_quote_method"] == "configfs" and attestation["platforms"] == ["tdx"]


def loads_boot_generation(verify: dict[str, Any], local_gpu_verification: bool) -> bool:
    site = verify.get("site")
    return (
        isinstance(site, dict)
        and set(site) == {"generation", "local_gpu_verification"}
        and site["generation"] == "/run/attestation-api/generation.json"
        and site["local_gpu_verification"] is local_gpu_verification
    )


def verify_config(conf: dict[str, Any], bind: str, local_gpu_verification: bool) -> None:
    if set(conf) - {"server", "auth", "nras", "token", "attestation", "verify"}:
        raise ValueError("unknown attestation service configuration section")
    if conf.get("server", {}).get("bind") != bind:
        raise ValueError(f"expected server.bind = {bind}")
    if not quotes_tdx_through_configfs(conf["attestation"]):
        raise ValueError("the site service must quote TDX through configfs for the Unix QGS socket")
    if not loads_boot_generation(conf.get("verify", {}), local_gpu_verification):
        raise ValueError(
            'verify.site requires exactly generation = "/run/attestation-api/generation.json" '
            f"and local_gpu_verification = {str(local_gpu_verification).lower()}"
        )


def without_local_gpu_verification(service: str) -> str:
    lines = service.split("\n")
    if lines.count(LOCAL_GPU_VERIFICATION) != 1:
        raise ValueError(f"Trust Authority finalization requires the exact line {LOCAL_GPU_VERIFICATION} once")
    lines[lines.index(LOCAL_GPU_VERIFICATION)] = "local_gpu_verification = false"
    return "\n".join(lines)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def is_approved_inventory(hashes: Any) -> bool:
    return (
        isinstance(hashes, dict)
        and set(hashes) == {"ta", "worker"}
        and all(is_sha256_hex(value) for value in hashes.values())
    )


def expected_digests(approval: Path) -> dict[str, str]:
    hashes = json.loads(approval.read_bytes())
    if not is_approved_inventory(hashes):
        raise ValueError("expected approved ta and worker executable SHA-256 digests")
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


def write_gpu_enrollment_unit(root: Path) -> None:
    unit = root / "etc/systemd/system/gpu-cc-enforce.service.d/90-enrollment.conf"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Service]\nEnvironment=GPU_CC_ENROLLMENT=/etc/c8s-site/gpu-ueids.json\n")


def finalize(root: Path, profile: Path) -> None:
    role = image_role(root)
    hashes = expected_digests(profile / "approved-verifiers.json")
    binaries = root / "usr/local/bin"
    refuse_connected_verifier(binaries / "attestation-api", role, hashes[role])
    config = root / "etc/attestation-api/config.toml"
    service = config.read_text()
    if role == "ta":
        service = without_local_gpu_verification(service)
    verify_config(tomllib.loads(service), "127.0.0.1:8400", local_gpu_verification=role == "worker")
    install_approved(profile / "verifiers" / role, binaries / "attestation-api", hashes[role])
    config.write_text(service)
    if role == "worker":
        write_gpu_enrollment_unit(root)


if __name__ == "__main__":
    try:
        finalize(Path(os.environ["BUILDROOT"]), Path(os.environ["SRCDIR"]) / "mkosi.profiles/site-offline")
    except (ValueError, KeyError, OSError) as err:
        sys.exit(str(err))
