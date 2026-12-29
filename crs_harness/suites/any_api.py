"""Checks that need nothing but an OpenAPI file."""
from ..run import DATA, ENDPOINTS, Run, Skip
from .data import invalid_values


def run_reading(run: Run) -> None:
    """Call every endpoint that only reads. The contract suite judges the answers."""
    for op in run.contract.operations:
        if op.method != "GET":
            continue
        with run.check(ENDPOINTS, f"{op.name} answers") as c:
            path, query, unknown = run.address(op)
            if unknown:
                raise Skip(f"set params.{unknown[0]} in the target file to test this")
            r = run.client.send("GET", path, params=query, auth=None if op.public else "main")
            c.expect(r.status and 200 <= r.status < 300, f"expected a 2xx, but {r.summary}")


def run_data(run: Run) -> None:
    """Send values that break the contract's own rules to every endpoint that takes a body."""
    for op in run.contract.operations:
        rules = (op.request_schema or {}).get("properties")
        if op.method not in ("POST", "PUT", "PATCH") or not rules:
            continue
        with run.check(DATA, f"{op.name} refuses invalid values", "The values come from the rules in the contract.") as c:
            run.need_writes()
            valid = run.target.examples.get(op.name) or op.example
            if not isinstance(valid, dict):
                raise Skip(f'add a valid body under examples, "{op.name}", in the target file to test this')
            path, query, unknown = run.address(op)
            if unknown:
                raise Skip(f"set params.{unknown[0]} in the target file to test this")
            tried = 0
            for name, schema in rules.items():
                attempts = [(f"{name} was {label}", valid | {name: value}) for label, value in invalid_values(schema)]
                if name in op.request_schema.get("required", []):
                    attempts.append((f"{name} was missing", {k: v for k, v in valid.items() if k != name}))
                for label, body in attempts:
                    r = run.client.send(op.method, path, params=query, json_body=body)
                    c.expect(r.status and 400 <= r.status < 500, f"{label}, but it returned {r.status or r.error}")
                    tried += 1
            c.note = f"{tried} invalid bodies"
            if not tried:
                raise Skip("the contract sets no rules for this body")
