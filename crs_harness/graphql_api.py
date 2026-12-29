"""A GraphQL schema as a contract: what can be asked, and what must come back."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import requests
from graphql import (
    GraphQLError, GraphQLSchema, OperationDefinitionNode, build_client_schema, build_schema, get_introspection_query,
    get_named_type, get_nullable_type, is_enum_type, is_input_object_type, is_leaf_type, is_list_type, is_non_null_type,
    is_object_type, is_required_argument, is_scalar_type, is_union_type, parse, print_schema,
)  # fmt: skip
from graphql.language import FieldNode, FragmentDefinitionNode, FragmentSpreadNode

from .contract import ContractError

DEPTH = 3
BUILT_IN = {"String": str, "ID": (str, int), "Boolean": bool, "Int": int, "Float": (int, float)}


def introspect(address: str, headers: dict, timeout: float) -> dict:
    try:
        response = requests.post(address, json={"query": get_introspection_query(descriptions=False)}, headers=headers, timeout=timeout, allow_redirects=False)
        body = response.json()
    except (requests.RequestException, ValueError) as error:
        raise ContractError(f"couldn't read the schema from {address}: {type(error).__name__}") from None
    if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
        raise ContractError(f"{address} wouldn't describe its schema (status {response.status_code}). Save the schema as a .graphql file and use that as the spec")
    return body["data"]


def load_schema(source, address: str, headers: dict, timeout: float) -> GraphQLSchema:
    try:
        if source == "introspection":
            return build_client_schema(introspect(address, headers, timeout))
        if str(source).startswith("http"):
            text = requests.get(str(source), timeout=timeout).text
        else:
            text = Path(source).read_text(encoding="utf-8")
        if text.lstrip().startswith("{"):
            saved = json.loads(text)
            return build_client_schema(saved.get("data", saved))
        return build_schema(text)
    except (OSError, ValueError, TypeError, GraphQLError, requests.RequestException) as error:
        raise ContractError(f"couldn't use the GraphQL schema {source}: {str(error).splitlines()[0]}") from None


class Operation:
    """One field of Query or Mutation, and a request that asks for everything in it."""

    def __init__(self, root: str, name: str, field, public: bool):
        self.name, self.field_name, self.field = f"{root} {name}", name, field
        self.method, self.path, self.reads, self.public = "POST", name, root == "query", public
        self.args, self.root = field.args, root
        self.required = [n for n, a in field.args.items() if is_required_argument(a)]
        self.responses = {"data": {}, "errors": {}}

    def document(self, given: dict, copies: int = 1) -> str:
        used = [n for n in self.args if n in given]
        outer = f"({', '.join(f'${n}: {self.args[n].type}' for n in used)})" if used else ""
        inner = f"({', '.join(f'{n}: ${n}' for n in used)})" if used else ""
        choice = selection(self.field.type)
        fields = " ".join(f"{'' if copies == 1 else f'a{i}: '}{self.field_name}{inner}{choice}" for i in range(copies))
        return f"{self.root} Check{outer} {{ {fields} }}"


def selection(kind, depth: int = DEPTH) -> str:
    """Every plain field, and every object inside it, a few levels deep."""
    kind = get_named_type(kind)
    if is_leaf_type(kind):
        return ""
    if is_union_type(kind):
        return " { __typename }"
    chosen = []
    for name, field in kind.fields.items():
        if any(is_required_argument(a) for a in field.args.values()):
            continue
        if is_leaf_type(get_named_type(field.type)):
            chosen.append(name)
        elif depth > 1:
            chosen.append(name + selection(field.type, depth - 1))
    return " { " + " ".join(chosen or ["__typename"]) + " }"


class GraphQLContract:
    kind, is_crs = "graphql", False

    def __init__(self, source, endpoint: str, *, address="", headers=None, timeout=20.0, public=(), schema=None):
        self.schema = schema or load_schema(source, address, headers or {}, timeout)
        self.endpoint, self.public = endpoint, set(public)
        roots = (("query", self.schema.query_type), ("mutation", self.schema.mutation_type))
        self.operations = [Operation(r, n, f, f"{r} {n}" in self.public) for r, t in roots if t for n, f in t.fields.items()]
        if not self.operations:
            raise ContractError("the GraphQL schema has no queries")
        text = print_schema(self.schema)
        self.title, self.version = "its GraphQL schema", hashlib.sha256(text.encode()).hexdigest()[:8]
        self.seen: dict[str, dict[str, int]] = {op.name: {} for op in self.operations}
        self.unchecked: set[str] = set()
        self.extra_fields: dict[str, set[str]] = {}

    def fresh(self):
        return GraphQLContract("", self.endpoint, public=self.public, schema=self.schema)

    def operation_for(self, method: str, path: str):
        return None  # every request has the same address

    def operation_of(self, exchange):
        name = exchange.operation or self.name_of(exchange)
        return next((op for op in self.operations if op.name == name), None)

    def name_of(self, exchange) -> str:
        """Which operation a hand-written request asks for."""
        try:
            return self.name_in(json.loads(exchange.request_body)["query"])
        except (ValueError, KeyError, TypeError):
            return ""

    @staticmethod
    def name_in(query: str) -> str:
        try:
            query = parse(query)
            definition = next(d for d in query.definitions if isinstance(d, OperationDefinitionNode))
            field = next(s for s in definition.selection_set.selections if isinstance(s, FieldNode))
        except (TypeError, StopIteration, GraphQLError):
            return ""
        return f"{definition.operation.value} {field.name.value}"

    @staticmethod
    def refused(exchange) -> bool:
        """GraphQL usually says no inside a 200."""
        if exchange.status and 400 <= exchange.status < 500:
            return True
        body = exchange.json
        return isinstance(body, dict) and bool(body.get("errors")) and not any(v is not None for v in (body.get("data") or {}).values())

    def check(self, exchange) -> list[str]:
        operation = self.operation_of(exchange)
        if operation is None or exchange.status is None:
            return []
        body, counts = exchange.json, self.seen[operation.name]
        if not isinstance(body, dict) or not ("data" in body or "errors" in body):
            counts["neither"] = counts.get("neither", 0) + 1
            if exchange.status in (401, 403, 413, 415, 429):
                return []  # turned away before it reached GraphQL
            return [f"status {exchange.status} should hold data or errors"]
        outcome = "errors" if body.get("errors") else "data"
        counts[outcome] = counts.get(outcome, 0) + 1
        problems = []
        errors = body.get("errors", [])
        if "errors" in body and not (isinstance(errors, list) and errors and all(isinstance(e, dict) and isinstance(e.get("message"), str) for e in errors)):
            problems.append("errors should be a list, each with a message")
        if exchange.status >= 500:
            problems.append(f"it answered with status {exchange.status}")
        if isinstance(body.get("data"), dict):
            try:
                document = parse(json.loads(exchange.request_body)["query"])
            except (ValueError, KeyError, GraphQLError):
                return problems
            problems += self._compare(document, body["data"], partial=bool(errors))
        return list(dict.fromkeys(problems))

    def _compare(self, document, data: dict, partial: bool) -> list[str]:
        definition = next(d for d in document.definitions if isinstance(d, OperationDefinitionNode))
        pieces = {d.name.value: d for d in document.definitions if isinstance(d, FragmentDefinitionNode)}
        root = self.schema.query_type if definition.operation.value == "query" else self.schema.mutation_type
        problems: list[str] = []

        def fields(kind, chosen, value, where):
            for node in chosen.selections:
                if not isinstance(node, FieldNode):  # a fragment
                    piece = pieces.get(node.name.value) if isinstance(node, FragmentSpreadNode) else node
                    if piece is None:
                        continue
                    on = piece.type_condition.name.value if piece.type_condition else kind.name
                    if on == kind.name or on == value.get("__typename"):
                        fields(self.schema.type_map[on], piece.selection_set, value, where)
                    continue
                name, key = node.name.value, (node.alias or node.name).value
                if name.startswith("__") or node.directives:
                    continue
                known = getattr(kind, "fields", {}).get(name)
                if known is None:
                    continue
                if key not in value:
                    problems.append(f"{where}{key} was asked for but is missing")
                else:
                    compare(known.type, node.selection_set, value[key], f"{where}{key}")

        def compare(kind, chosen, value, where):
            if value is None:
                if is_non_null_type(kind) and not partial:
                    problems.append(f"{where} must not be null")
                return
            kind = get_nullable_type(kind)
            if is_list_type(kind):
                if not isinstance(value, list):
                    problems.append(f"{where} should be a list")
                    return
                for item in value:
                    compare(kind.of_type, chosen, item, f"{where}[]")
            elif is_enum_type(kind):
                if value not in kind.values:
                    problems.append(f"{where} is {value!r}, which is not one of {', '.join(kind.values)}")
            elif is_scalar_type(kind):
                wanted = BUILT_IN.get(kind.name)
                wrong_flag = isinstance(value, bool) and kind.name in ("Int", "Float", "ID")
                if wanted and (not isinstance(value, wanted) or wrong_flag):
                    problems.append(f"{where} should be {kind.name}, but it is {value!r}"[:160])
            elif not isinstance(value, dict):
                problems.append(f"{where} should be an object")
            elif chosen:
                fields(self.schema.type_map.get(value.get("__typename"), kind) if is_object_type(self.schema.type_map.get(value.get("__typename"))) else kind, chosen, value, where + ".")

        fields(root, definition.selection_set, data, "")
        return problems

    def going_round(self) -> tuple[Operation, list[str]] | None:
        """A query whose answer can contain itself, such as author > books > author."""
        for op in self.operations:
            if not op.reads or op.required:
                continue
            start = get_named_type(op.field.type)
            waiting, met = [(start, [])], {start.name}
            while waiting:
                kind, path = waiting.pop(0)
                for name, field in getattr(kind, "fields", {}).items():
                    after = get_named_type(field.type)
                    if is_leaf_type(after) or any(is_required_argument(a) for a in field.args.values()):
                        continue
                    if after is start:
                        return op, [*path, name]
                    if after.name not in met and len(path) < 4:
                        met.add(after.name)
                        waiting.append((after, [*path, name]))
        return None


def wrong_values(kind) -> list[tuple[str, object]]:
    """Values the schema rules out."""
    found: list[tuple[str, object]] = []
    if is_non_null_type(kind):
        found.append(("null", None))
        kind = kind.of_type
    if is_list_type(kind) or is_input_object_type(kind):
        found.append(("a number", 12345))
    elif is_enum_type(kind):
        found.append(("not on the list", "SOMETHING_ELSE"))
    elif is_scalar_type(kind):
        found += {"Int": [("words", "two"), ("a fraction", 1.5)], "Float": [("words", "two")], "Boolean": [("words", "yes")], "String": [("a number", 12345)], "ID": [("a list", [[1]])]}.get(kind.name, [])
    return found


