"""Starts the bundled API on a free port for as long as it is needed."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import requests

from .config import ROOT, Mock

DEMO = {
    "CRS_DEMO_CLIENT_ID": "demo-partner", "CRS_DEMO_CLIENT_SECRET": "demo-secret",
    "CRS_OTHER_CLIENT_ID": "other-partner", "CRS_OTHER_CLIENT_SECRET": "other-secret",
}  # fmt: skip


@contextmanager
def mock_server(settings: Mock):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    environment = {
        **os.environ, "CRS_AUTH": "on", "CRS_DEFECTS": str(settings.defects),
        "CRS_RATE_LIMIT": str(settings.rate_limit), "CRS_FLAKY_EVERY": str(settings.flaky_every),
    }  # fmt: skip
    command = [sys.executable, "-m", "uvicorn", "mock_crs.app:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "error"]
    process = subprocess.Popen(command, cwd=ROOT, env=environment)
    address = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                if requests.get(f"{address}/health", timeout=1).status_code == 200:
                    break
            except requests.RequestException:
                pass
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("the bundled API didn't start")
            time.sleep(0.1)
        yield address
    finally:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
