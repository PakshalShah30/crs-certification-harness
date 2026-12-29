"""Checks written in YAML, for whatever makes your API different."""
from __future__ import annotations

import re
import secrets
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import quote

import yaml

from ..config import ConfigError
from ..run import YOURS, Run, Skip

STEP_KEYS = {"send", "body", "query", "headers", "auth", "expect", "save"}
CHECK_KEYS = {"name", "why", "steps", "clean_up"}
EXPECT_KEYS = {"status", "body", "has", "missing", "headers", "under_ms"}
PLACEHOLDER = re.compile(r"\{\{\s*([\w.+-]+)\s*\}\}")
NOTHING = object()


def load_checks(path: str | Path) -> list[dict]:
    """Read the file and point out mistakes before anything is sent."""
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ConfigError(f"couldn't read {path}: {error}") from None
    checks = raw.get("checks") if isinstance(raw, dict) else None
    if not isinstance(checks, list) or not checks:
        raise ConfigError(f"{path} needs a list called checks")
    names = set()
    for number, check in enumerate(checks, 1):
        label = f"check {number} in {path}"
        if not isinstance(check, dict) or not check.get("name") or not isinstance(check.get("steps"), list):
            raise ConfigError(f"{label} needs a name and a list of steps")
        if check["name"] in names:
            raise ConfigError(f"two checks in {path} are called {check['name']!r}")
        names.add(check["name"])
        refuse_unknown(label, check, CHECK_KEYS)
        for step in check["steps"] + (check.get("clean_up") or []):
            if not isinstance(step, dict) or not re.match(r"^(GET|POST|PUT|PATCH|DELETE) /", str(step.get("send", ""))):
                raise ConfigError(f'{label}: every step needs something to send, such as "GET /customers"')
            refuse_unknown(label, step, STEP_KEYS)
            refuse_unknown(label, step.get("expect") or {}, EXPECT_KEYS)
            if step.get("auth", "main") not in ("main", "other", "none"):
                raise ConfigError(f"{label}: auth must be main, other or none")
    return checks


def refuse_unknown(label: str, given: dict, known: set) -> None:
    if unknown := set(map(str, given)) - known:
        raise ConfigError(f"{label}: unknown setting {', '.join(sorted(unknown))}. Known: {', '.join(sorted(known))}")


def look_up(body, path: str):
    """Follow a path such as items.0.price."""
    for part in str(path).split("."):
        if isinstance(body, dict) and part in body:
            body = body[part]
        elif isinstance(body, list) and part.isdigit() and int(part) < len(body):
            body = body[int(part)]
        else:
            return NOTHING
    return body


def fill(value, saved: dict, in_path: bool = False):
    """Replace {{name}} with a saved value, {{today+30}} with a date."""
    if isinstance(value, dict):
        return {k: fill(v, saved) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, saved) for v in value]
    if not isinstance(value, str):
        return value

    def find(name: str):
        if day := re.fullmatch(r"today([+-]\d+)?", name):
            return (date.today() + timedelta(days=int(day[1] or 0))).isoformat()
        if name == "random":
            return secrets.token_hex(4)
        if name not in saved:
            raise Skip(f"{{{{{name}}}}} was never saved by an earlier step")
        return saved[name]

    if whole := PLACEHOLDER.fullmatch(value.strip()):
        return find(whole[1])  # keeps numbers as numbers
    return PLACEHOLDER.sub(lambda m: quote(str(find(m[1])), safe="") if in_path else str(find(m[1])), value)


def status_matches(status: int | None, wanted) -> bool:
    options = wanted if isinstance(wanted, list) else [wanted]
    return status is not None and any(str(o).lower() in (str(status), f"{status // 100}xx") for o in options)


def take_step(run: Run, c, step: dict, saved: dict, checking: bool = True) -> None:
    method, path = step["send"].split(" ", 1)
    auth = {"none": None}.get(step.get("auth", "main"), step.get("auth", "main"))
    if auth == "other" and run.client.other is None:
        raise Skip("no second_partner is set for this target")
    headers = fill(step.get("headers") or {}, saved)
    r = run.client.send(method, fill(path, saved, in_path=True), json_body=fill(step.get("body"), saved),
                        params=fill(step.get("query"), saved), auth=auth, headers=headers)  # fmt: skip
    if not checking:
        return
    expect = fill(step.get("expect") or {}, saved)
    c.expect(status_matches(r.status, expect.get("status", "2xx")), f"expected {expect.get('status', '2xx')}, but {r.summary}")
    body = r.json
    for key, wanted in (expect.get("body") or {}).items():
        found = look_up(body, key)
        c.expect(found == wanted and type(found) is not type(NOTHING), f"{key} should be {wanted!r}, but it is " + ("missing" if found is NOTHING else repr(found)))
    for key in expect.get("has") or []:
        c.expect(look_up(body, key) is not NOTHING, f"{key} is missing")
    for key in expect.get("missing") or []:
        c.expect(look_up(body, key) is NOTHING, f"{key} should not be in the answer")
    present = {k.lower() for k in r.response_headers}
    for name in expect.get("headers") or []:
        c.expect(name.lower() in present, f"the {name} header is missing")
    if "under_ms" in expect:
        c.expect(r.elapsed_ms <= expect["under_ms"], f"took {r.elapsed_ms} ms, and the limit is {expect['under_ms']}")
    for name, key in (step.get("save") or {}).items():
        value = look_up(body, key)
        if c.expect(value is not NOTHING, f"{key} is missing, so {name} couldn't be saved"):
            saved[name] = value


def run(run: Run) -> None:
    for item in load_checks(run.target.find(run.target.checks)):
        with run.check(YOURS, item["name"], item.get("why", "")) as c:
            if any(not step["send"].startswith("GET ") for step in item["steps"]):
                run.need_writes()
            saved: dict = {}
            try:
                for step in item["steps"]:
                    take_step(run, c, step, saved)
                    if c.status == "fail":
                        break  # later steps usually depend on this one
            finally:
                for step in item.get("clean_up") or []:
                    try:
                        take_step(run, c, step, saved, checking=False)
                    except Skip:
                        pass  # nothing was made, so there is nothing to clean up
