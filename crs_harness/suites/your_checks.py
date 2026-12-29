"""Checks written in YAML, for whatever makes your API different."""
from __future__ import annotations

import hashlib
import re
from decimal import Decimal
from pathlib import Path

import yaml

from .. import samples
from ..config import ConfigError
from ..run import YOURS, Run, Skip
from . import soap
from .fill import NotSaved, fill

STEP_KEYS = {"send", "graphql", "variables", "soap", "form", "files", "body", "query", "headers", "auth", "expect", "save"}
CHECK_KEYS = {"name", "why", "steps", "clean_up"}
EXPECT_KEYS = {"errors", "file", "status", "body", "has", "missing", "headers", "under_ms"}
NOTHING = object()


def load_checks(path: str | Path) -> list[dict]:
    """Read the file and point out mistakes before anything is sent."""
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ConfigError(f"couldn't read {path}: {error}") from None
    checks = raw.get("checks") if isinstance(raw, dict) else None
    if not isinstance(checks, list):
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
            kinds = [k for k in ("send", "graphql", "soap") if isinstance(step, dict) and step.get(k)]
            if len(kinds) != 1 or (kinds == ["send"] and not re.match(r"^(GET|POST|PUT|PATCH|DELETE) /", str(step["send"]))):
                raise ConfigError(f'{label}: every step needs something to send, such as "GET /customers" (or one of graphql, soap)')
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


def status_matches(status: int | None, wanted) -> bool:
    options = wanted if isinstance(wanted, list) else [wanted]
    return status is not None and any(str(o).lower() in (str(status), f"{status // 100}xx") for o in options)


def send_step(run: Run, step: dict, saved: dict):
    auth = {"none": None}.get(step.get("auth", "main"), step.get("auth", "main"))
    if auth == "other" and run.client.other is None:
        raise Skip("no second_partner is set for this target")
    common = {"auth": auth, "headers": fill(step.get("headers") or {}, saved)}
    if "graphql" in step:
        if run.contract.kind != "graphql":
            raise Skip("this target isn't a GraphQL API")
        body = {"query": step["graphql"], "variables": fill(step.get("variables") or {}, saved)}
        return run.client.send("POST", run.contract.endpoint, json_body=body, operation=run.contract.name_in(step["graphql"]), **common)
    if "soap" in step:
        op = next((op for op in run.contract.operations if op.name == step["soap"]), None)
        if run.contract.kind != "soap" or op is None:
            raise Skip(f"{step['soap']} is not a SOAP operation of this target")
        return soap.call(run, op, fill(step.get("body") or {}, saved), **common)
    method, path = step["send"].split(" ", 1)
    files = None
    if step.get("files"):
        paths = {name: run.target.find(str(fill(p, saved))) for name, p in step["files"].items()}
        if absent := [str(p) for p in paths.values() if not p.is_file()]:
            raise ConfigError(f"file not found: {absent[0]}")
        files = [(name, samples.from_disk(p)) for name, p in paths.items()]
    return run.client.send(method, fill(path, saved, in_path=True), json_body=fill(step.get("body"), saved), form=fill(step.get("form"), saved),
                           files=files, params=fill(step.get("query"), saved), **common)  # fmt: skip


def writes(run: Run, step: dict) -> bool:
    if "graphql" in step:
        return re.search(r"\bmutation\b", step["graphql"]) is not None
    if "soap" in step:
        return step["soap"] not in run.target.reads
    return not step["send"].startswith("GET ")


def same(found, wanted, is_text: bool) -> bool:
    """XML holds only text, so 120 there is as good as 120.00."""
    if found == wanted or not is_text:
        return found == wanted and type(found) is not type(NOTHING)
    if isinstance(wanted, bool):
        return str(found).lower() in (("true", "1") if wanted else ("false", "0"))
    try:
        return Decimal(str(found)) == Decimal(str(wanted))
    except ArithmeticError:
        return str(found) == str(wanted)


def take_step(run: Run, c, step: dict, saved: dict, checking: bool = True) -> None:
    r = send_step(run, step, saved)
    if not checking:
        return
    expect = fill(step.get("expect") or {}, saved)
    # SOAP reports an error as a 500, and GraphQL may use any status for one.
    usual = ["2xx", "4xx", "5xx"] if expect.get("errors") else "2xx"
    c.expect(status_matches(r.status, expect.get("status", usual)), f"expected {expect.get('status', usual)}, but {r.summary}")
    if "graphql" in step or "soap" in step or "errors" in expect:
        wanted, got = bool(expect.get("errors", False)), run.contract.refused(r) or bool(isinstance(r.json, dict) and r.json.get("errors"))
        c.expect(got == wanted, f"expected {'an error' if wanted else 'no errors'}, but got: {r.response_body[:200]}")
    if "file" in expect:
        path = run.target.find(expect["file"])
        if not path.is_file():
            raise ConfigError(f"file not found: {path}")
        c.expect(hashlib.sha256(path.read_bytes()).hexdigest() == r.sha256, f"the file that came back is not the same as {path.name}")
    body, is_text = r.data, r.response_body.lstrip().startswith("<")
    for key, wanted in (expect.get("body") or {}).items():
        found = look_up(body, key)
        c.expect(same(found, wanted, is_text), f"{key} should be {wanted!r}, but it is " + ("missing" if found is NOTHING else repr(found)))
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
            if any(writes(run, step) for step in item["steps"]):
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
                    except (Skip, NotSaved):
                        pass  # nothing was made, so there is nothing to clean up
