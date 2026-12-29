"""Compares every response with the OpenAPI contract.

Nothing here is written per endpoint. Paths, status codes, required headers and
body schemas all come from the spec file, so a change to the contract changes
what is checked.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

import yaml
from openapi_schema_validator import OAS30Validator, oas30_format_checker
from openapi_spec_validator import validate as validate_spec

METHODS = ("get", "post", "put", "patch", "delete")


class ContractError(Exception):
    """The spec file itself can't be used."""


class Operation:
    def __init__(self, method: str, path: str, details: dict, public: bool):
        self.method, self.path, self.public = method.upper(), path, public
        self.name = f"{self.method} {path}"
        self.responses = {str(code): r for code, r in details["responses"].items()}
        body = details.get("requestBody", {}).get("content", {}).get("application/json", {})
        self.request_schema = body.get("schema")
        self._pattern = re.compile("^" + re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(path)) + "$")

    def matches(self, method: str, path: str) -> bool:
        return self.method == method.upper() and bool(self._pattern.match(path))


class Contract:
    def __init__(self, spec: str | Path | dict):
        document = spec if isinstance(spec, dict) else yaml.safe_load(Path(spec).read_text())
        try:
            validate_spec(document)
        except Exception as error:
            raise ContractError(f"the OpenAPI file is not valid: {str(error).splitlines()[0]}") from None
        self.version = document["info"]["version"]
        self.title = document["info"]["title"]
        self._document = document
        default_security = document.get("security", [])
        self.operations = [
            Operation(method, path, self._expand(item[method]), public=not item[method].get("security", default_security))
            for path, item in document["paths"].items()
            for method in METHODS
            if method in item
        ]
        self.seen: dict[str, dict[str, int]] = {op.name: {} for op in self.operations}
        self.extra_fields: dict[str, set[str]] = {}

    def _expand(self, node, trail=()):
        """Replace every $ref with what it points to."""
        if isinstance(node, list):
            return [self._expand(item, trail) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            ref = node["$ref"]
            if not ref.startswith("#/"):
                raise ContractError(f"only references within the same file are supported: {ref}")
            if ref in trail:
                raise ContractError(f"schemas that refer to themselves are not supported: {ref}")
            found = self._document
            for part in ref[2:].split("/"):
                found = found[part.replace("~1", "/").replace("~0", "~")]
            return self._expand(found, (*trail, ref))
        return {key: self._expand(value, trail) for key, value in node.items()}

    def operation_for(self, method: str, path: str) -> Operation | None:
        path = urlparse(path).path
        # An exact path wins over one with a parameter in the same place.
        matches = [op for op in self.operations if op.matches(method, path)]
        return min(matches, key=lambda op: op.path.count("{"), default=None)

    def check(self, exchange) -> list[str]:
        """Return every way this response departs from the contract."""
        operation = self.operation_for(exchange.method, exchange.path)
        if operation is None or exchange.status is None:
            return []
        code = str(exchange.status)
        counts = self.seen[operation.name]
        counts[code] = counts.get(code, 0) + 1

        expected = operation.responses.get(code) or operation.responses.get(f"{code[0]}XX") or operation.responses.get("default")
        if expected is None:
            return [f"status {code} is not in the contract, which allows {', '.join(sorted(operation.responses))}"]

        problems = []
        headers = {k.lower(): v for k, v in exchange.response_headers.items()}
        for name, header in expected.get("headers", {}).items():
            if header.get("required") and name.lower() not in headers:
                problems.append(f"status {code} must include a {name} header")

        schema = expected.get("content", {}).get("application/json", {}).get("schema")
        if schema:
            if "json" not in headers.get("content-type", ""):
                return problems + [f"status {code} should return JSON, not {headers.get('content-type') or 'an untyped body'}"]
            body = exchange.json
            validator = OAS30Validator(schema, format_checker=oas30_format_checker)
            for error in sorted(validator.iter_errors(body), key=lambda e: list(map(str, e.path))):
                where = ".".join(re.sub(r"^\d+$", "[]", str(p)) for p in error.path)
                problems.append(f"status {code}: {where + ': ' if where else ''}{self._short(error.message)}")
            self._note_extra_fields(operation.name, schema, body)
        return list(dict.fromkeys(problems))

    @staticmethod
    def _short(message: str, limit: int = 160) -> str:
        return message if len(message) <= limit else message[: limit - 3] + "..."

    def _note_extra_fields(self, name: str, schema: dict, body, where: str = "") -> None:
        """Fields the contract doesn't mention are allowed, but worth knowing about."""
        if isinstance(body, dict) and schema.get("properties"):
            for key, value in body.items():
                if key in schema["properties"]:
                    self._note_extra_fields(name, schema["properties"][key], value, f"{where}{key}.")
                else:
                    self.extra_fields.setdefault(name, set()).add(where + key)
        elif isinstance(body, list) and schema.get("items"):
            for item in body:
                self._note_extra_fields(name, schema["items"], item, where)
