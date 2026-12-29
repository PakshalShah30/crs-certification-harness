import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import requests

HERE = Path(__file__).parent


@contextmanager
def serve(app: str, health: str, **settings):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    env = os.environ | settings | {"PYTHONPATH": str(HERE.parent)}
    process = subprocess.Popen([sys.executable, "-m", "uvicorn", f"{app}:app", "--port", str(port), "--log-level", "error"], cwd=HERE / "samples", env=env)
    address = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            try:
                requests.get(address + health, timeout=1)
                break
            except requests.RequestException:
                time.sleep(0.1)
        yield address
    finally:
        process.terminate()
        process.wait(5)


def results(folder: Path, name: str) -> tuple[dict, dict]:
    result = json.loads((folder / f"reports/{name}/certification-report.json").read_text())
    return result, {c["name"]: c for c in result["checks"]}


def failed(checks: dict) -> set[str]:
    return {name for name, c in checks.items() if c["status"] in ("fail", "error")}
