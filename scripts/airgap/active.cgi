#!/usr/bin/env python3
"""Serve the active selection from the trusted authority under its pinned TLS leaf."""

import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path


def is_valid_request(method: str | None, challenge: str) -> bool:
    return method == "GET" and re.fullmatch("[0-9a-f]{64}", challenge) is not None


def site_time(state: Path) -> datetime:
    instant = datetime.fromisoformat(
        subprocess.check_output([state / "site-time"], timeout=8, text=True).strip()
    )
    if instant.utcoffset() != UTC.utcoffset(instant):
        raise ValueError("expected site UTC")
    return instant


def respond(status: str) -> None:
    sys.stdout.write(
        f"Status: {status}\r\n"
        "Cache-Control: no-store\r\n"
        "\r\n"
    )


def serve_selection(selection: bytes, instant: datetime, challenge: str) -> None:
    headers = (
        "Content-Type: application/json\r\n"
        "Cache-Control: no-store\r\n"
        f"X-C8s-Time: {instant.isoformat()}\r\n"
        f"X-C8s-Challenge: {challenge}\r\n"
        "\r\n"
    )
    sys.stdout.buffer.write(headers.encode() + selection)


def main() -> None:
    state = Path(os.environ.get("C8S_SITE_STATE", "/etc/c8s/site"))
    challenge = os.environ.get("HTTP_X_C8S_CHALLENGE", "")
    if not is_valid_request(os.environ.get("REQUEST_METHOD"), challenge):
        respond("400 Bad Request")
        return
    try:
        instant = site_time(state)
        selection = (state / "active").read_bytes()
    except (OSError, ValueError, subprocess.SubprocessError):
        respond("503 Service Unavailable")
        return
    serve_selection(selection, instant, challenge)


if __name__ == "__main__":
    main()
