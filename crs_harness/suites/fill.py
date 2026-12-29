"""Placeholders: {{name}} for a saved value, {{today+30}} for a date, {{random}} for something new."""
from __future__ import annotations

import re
import secrets
from datetime import date, timedelta
from urllib.parse import quote

PLACEHOLDER = re.compile(r"\{\{\s*([\w.+-]+)\s*\}\}")


class NotSaved(Exception):
    """A placeholder with nothing to put in it."""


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
            raise NotSaved(f"{{{{{name}}}}} was never saved by an earlier step")
        return saved[name]

    if whole := PLACEHOLDER.fullmatch(value.strip()):
        return find(whole[1])  # keeps numbers as numbers
    return PLACEHOLDER.sub(lambda m: quote(str(find(m[1])), safe="") if in_path else str(find(m[1])), value)
