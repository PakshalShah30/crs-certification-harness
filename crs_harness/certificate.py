"""Fills in an HTML certificate, using the bundled design or your own.

A certificate is only issued for a run that passed. The template decides how it
looks, never whether it is deserved.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

from jinja2 import StrictUndefined, TemplateError
from jinja2.sandbox import SandboxedEnvironment

from .config import ROOT, ConfigError

DEFAULT_TEMPLATE = ROOT / "templates" / "certificate.html"


class NotEarned(Exception):
    """This run can't have a certificate. The message says why."""


def fingerprint(result: dict) -> str:
    """Changes if anything in a saved result changes, which catches slips. It is not a signature."""
    content = {k: v for k, v in result.items() if k != "fingerprint"}
    return hashlib.sha256(json.dumps(content, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def details(result: dict) -> dict:
    """Everything a template can use."""
    checks = result["checks"]
    areas = []
    for name in dict.fromkeys(c["category"] for c in checks):
        group = [c for c in checks if c["category"] == name]
        areas.append({"name": name, "passed": sum(c["status"] == "pass" for c in group), "not_tested": sum(c["status"] == "skip" for c in group)})
    when = datetime.fromisoformat(result["started"])
    return {
        "number": f"{when:%Y%m%d}-{result['fingerprint'][:8].upper()}",
        "system": result["target"],
        "address": result["address"],
        "date": f"{when.day} {when:%B %Y}",
        "contract": result["contract"],
        "contract_version": result["contract_version"],
        "prepared_by": result["prepared_by"],
        "passed": sum(c["status"] == "pass" for c in checks),
        "requests": result["requests"],
        "areas": areas,
        "checks": [{"name": c["name"], "area": c["category"]} for c in checks if c["status"] == "pass"],
        "not_tested": [{"name": c["name"], "reason": c["note"]} for c in checks if c["status"] == "skip"],
        "complete": not any(c["status"] == "skip" for c in checks),
    }


def render(result: dict, template: str | Path | None = None) -> str:
    if result.get("fingerprint") != fingerprint(result):
        raise NotEarned("the saved results were changed after the run")
    if result["planted"]:
        raise NotEarned("the run had planted failures")
    if result["verdict"] != "PASS":
        raise NotEarned("the run didn't pass")
    if not result["full_run"]:
        raise NotEarned("only some areas were run")
    path = Path(template) if template else DEFAULT_TEMPLATE
    environment = SandboxedEnvironment(autoescape=True, undefined=StrictUndefined)
    values = details(result)
    try:
        return environment.from_string(path.read_text(encoding="utf-8")).render(values)
    except OSError as error:
        raise ConfigError(f"couldn't read the template {path}: {error.strerror}") from None
    except TemplateError as error:
        line = f", line {error.lineno}" if getattr(error, "lineno", None) else ""
        raise ConfigError(f"problem in {path.name}{line}: {error}. Available: {', '.join(sorted(values))}") from None
