"""Runs the booking flow through Newman, using the real Postman collection."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlencode, urlparse

from ..client import Exchange
from ..config import ROOT
from ..run import FUNCTIONAL, Run, slug

COLLECTION = ROOT / "collection" / "crs-certification.postman_collection.json"
READ_FOLDERS = ["1 - System", "2 - Properties", "3 - Rates", "4 - Availability"]


def find_newman() -> str | None:
    for folder in (Path.cwd(), ROOT):
        local = folder / "node_modules" / ".bin" / "newman"
        if local.exists():
            return str(local)
    return shutil.which("newman")


def run(run: Run) -> None:
    checkin, checkout = run.stay()
    data = run.target.data
    values = {
        "baseUrl": run.client.base_url, "propertyId": data.property_id, "rateId": data.rate_id,
        "roomType": data.room_type, "checkin": checkin, "checkout": checkout,
        "unknownPropertyId": data.unknown_property_id, "unknownReservationId": data.unknown_reservation_id,
    }  # fmt: skip
    for name, value in run.client.main.headers().items():
        values |= {"authHeader": name, "authValue": value}

    # The environment and Newman's output both hold credentials, so they live in
    # a private temporary folder and are gone when this function returns.
    with tempfile.TemporaryDirectory() as folder:
        environment, output = Path(folder, "environment.json"), Path(folder, "newman.json")
        environment.write_text(json.dumps({"values": [{"key": k, "value": v, "enabled": True} for k, v in values.items()]}))
        command = [find_newman(), "run", str(COLLECTION), "-e", str(environment), "-r", "json", "--reporter-json-export", str(output)]
        command += ["--timeout-request", str(int(run.target.timeout * 1000)), "--ignore-redirects"]
        # Folder 0 resets the mock. It must never be sent to a partner.
        for name in READ_FOLDERS + (["5 - Reservations"] if run.target.allow_writes else []):
            command += ["--folder", name]
        result = subprocess.run(command, capture_output=True, text=True, env={**os.environ, "NO_COLOR": "1"})
        if not output.exists():
            raise RuntimeError("Newman didn't finish: " + run.client.hide((result.stderr or result.stdout).strip()[-400:]))
        report = json.loads(output.read_text())
    for execution in report["run"]["executions"]:
        add_result(run, execution)


def add_result(run: Run, execution: dict) -> None:
    name = execution["item"]["name"]
    with run.check(FUNCTIONAL, name) as c:
        run.record(to_exchange(run, execution))
        for assertion in execution.get("assertions", []):
            error = assertion.get("error")
            c.expect(not error, f"{assertion['assertion']}: {error['message']}" if error else "")
        if execution.get("requestError"):
            c.expect(False, f"no answer: {execution['requestError'].get('code', 'network error')}")
    assert c.id == f"{slug(FUNCTIONAL)}.{slug(name)}"


def to_exchange(run: Run, execution: dict) -> Exchange:
    request, response = execution["request"], execution.get("response") or {}
    url = request["url"]
    port = f":{url['port']}" if url.get("port") else ""
    query = urlencode({q["key"]: q["value"] for q in url.get("query") or []})
    full = f"{url.get('protocol', 'http')}://{'.'.join(url['host'])}{port}/{'/'.join(url.get('path') or [])}"
    path = urlparse(full).path.removeprefix(urlparse(run.client.base_url).path.rstrip("/"))
    client = run.client
    return Exchange(
        method=request["method"],
        path=path,
        url=client.hide(full + (f"?{query}" if query else "")),
        request_headers=client.hide_headers({h["key"]: h["value"] for h in request.get("header") or []}),
        request_body=client.hide((request.get("body") or {}).get("raw", "")),
        status=response.get("code"),
        response_headers=client.hide_headers({h["key"]: h["value"] for h in response.get("header") or []}),
        response_body=client.hide(bytes((response.get("stream") or {}).get("data", [])).decode("utf-8", "replace")),
        elapsed_ms=response.get("responseTime") or 0,
        error="" if response else "no answer",
    )
