"""Failures you plant yourself, to find out whether your checks notice them.

The API is never touched. Its answer is changed after it arrives, so this is
safe to use with any system. A run with planted failures can't be certified.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml
from lxml import etree

from . import xmltools
from .config import ConfigError


@dataclass
class Planted:
    name: str
    on: str  # "GET /customers/{id}" or "GET /customers/*"
    when_status: int | None = None
    status: int | None = None
    set: dict = field(default_factory=dict)
    remove: list = field(default_factory=list)
    body: object = None
    headers: dict = field(default_factory=dict)
    remove_headers: list = field(default_factory=list)
    slower_by_ms: int = 0
    used: int = 0
    caught_by: list = field(default_factory=list)

    def __post_init__(self):
        method, _, path = self.on.partition(" ")
        pieces = re.split(r"(\{[^/]+?\}|\*)", path)
        pattern = "".join(".*" if p == "*" else "[^/]+" if p.startswith("{") else re.escape(p) for p in pieces)
        self._method, self._path = method.upper(), re.compile(f"^{pattern}$")

    def matches(self, exchange) -> bool:
        if exchange.status is None or self.when_status not in (None, exchange.status):
            return False
        if exchange.operation:
            return exchange.operation == self.on
        return (
            self._method in (exchange.method, "ANY")
            and bool(self._path.match(exchange.path.split("?")[0]))
        )

    def apply(self, exchange) -> None:
        self.used += 1
        if self.status:
            exchange.status = self.status
        body = exchange.json
        if exchange.response_body.lstrip().startswith("<") and self.body is None:
            exchange.response_body = change_xml(exchange.response_body, self.set, self.remove)
            body = None
        elif isinstance(self.body, str):
            exchange.response_body, body = self.body, None
        elif self.body is not None:
            body = self.body
        for path, value in self.set.items():
            change(body, path.split("."), value)
        for path in self.remove:
            change(body, path.split("."))
        if body is not None and (self.body is not None or self.set or self.remove):
            exchange.response_body = json.dumps(body, ensure_ascii=False)
        gone = {name.lower() for name in self.remove_headers}
        exchange.response_headers = {k: v for k, v in exchange.response_headers.items() if k.lower() not in gone} | self.headers
        exchange.elapsed_ms += self.slower_by_ms


REMOVE = object()


def change_xml(text: str, values: dict, gone: list) -> str:
    """In XML, name the element. Every element with that name is changed."""
    root = xmltools.parse(text)
    if root is None:
        return text
    for element in [e for e in root.iter() if isinstance(e.tag, str)]:
        name = xmltools.name(element)
        if name in gone and element.getparent() is not None:
            element.getparent().remove(element)
        elif name in values:
            for inner in list(element):
                element.remove(inner)
            element.text = str(values[name])
    return etree.tostring(root, encoding="unicode")


def change(body, path: list[str], value=REMOVE) -> None:
    """Set or remove one value. `*` in a path means every item of a list."""
    head, rest = path[0], path[1:]
    if isinstance(body, list):
        if head == "*":
            places = range(len(body))
        elif head.isdigit() and int(head) < len(body):
            places = [int(head)]
        else:
            return
        for place in reversed(places):
            if rest:
                change(body[place], rest, value)
            elif value is REMOVE:
                del body[place]
            else:
                body[place] = value
    elif isinstance(body, dict):
        if rest:
            change(body.get(head), rest, value)
        elif value is REMOVE:
            body.pop(head, None)
        else:
            body[head] = value


def load_planted(path: str | Path) -> list[Planted]:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ConfigError(f"couldn't read {path}: {error}") from None
    items = raw.get("failures") if isinstance(raw, dict) else None
    if not isinstance(items, list) or not items:
        raise ConfigError(f"{path} needs a list called failures")
    allowed = {f.name for f in fields(Planted)} - {"used", "caught_by"}
    found = []
    for number, item in enumerate(items, 1):
        # YAML reads a bare `on` as true, so accept that spelling as well.
        item = {("on" if key is True else key): value for key, value in item.items()} if isinstance(item, dict) else {}
        label = f"failure {number} in {path}"
        if unknown := set(item) - allowed:
            raise ConfigError(f"{label}: unknown setting {', '.join(map(str, sorted(unknown, key=str)))}. Known: {', '.join(sorted(allowed))}")
        if not item.get("name") or not item.get("on"):
            raise ConfigError(f'{label} needs a name and an endpoint, such as on: "GET /customers/*"')
        found.append(Planted(**item))
        if not set(item) - {"name", "on", "when_status"}:
            raise ConfigError(f"{label} doesn't change anything")
    return found
