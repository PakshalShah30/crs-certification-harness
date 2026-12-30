"""Checks for a GraphQL API. Whatever the schema describes is what gets tested."""
from __future__ import annotations

from graphql import get_named_type, get_nullable_type, is_input_object_type

from ..graphql_api import wrong_values
from ..run import DATA, ENDPOINTS, SECURITY, Run, Skip
from . import hardening
from .fill import fill
from .security import HOSTILE, LEAKS, slowed_down


def variables_for(run: Run, op) -> dict:
    given = run.target.examples.get(op.name)
    if given is None:
        given = {n: run.target.params[n] for n in op.args if n in run.target.params}
    if missing := [n for n in op.required if n not in given]:
        raise Skip(f'add {missing[0]} under examples, "{op.name}", in the target file to test this')
    return fill(given, {})


def ask(run: Run, op, given: dict, *, document: str | None = None, **options):
    body = {"query": document or op.document(given), "variables": given}
    return run.client.send("POST", run.contract.endpoint, json_body=body, operation=op.name, **options)


def answered(r) -> bool:
    return r.status == 200 and isinstance(r.json, dict) and not r.json.get("errors") and isinstance(r.json.get("data"), dict)


def why_not(r) -> str:
    errors = r.json.get("errors") if isinstance(r.json, dict) else None
    first = errors[0].get("message") if isinstance(errors, list) and errors and isinstance(errors[0], dict) else None
    return f"{r.summary}" + (f": {first}"[:200] if first else "")


def run_reading(run: Run) -> None:
    for op in run.contract.operations:
        if op.reads:
            with run.check(ENDPOINTS, f"{op.name} answers") as c:
                r = ask(run, op, variables_for(run, op), auth=run.client.stranger if op.public else "main")
                c.expect(answered(r), f"expected data and no errors, but {why_not(r)}")


def run_data(run: Run) -> None:
    for op in run.contract.operations:
        if not op.args:
            continue
        with run.check(DATA, f"{op.name} refuses invalid values", "The values come from the types in the schema.") as c:
            if not op.reads:
                run.need_writes()
            valid = variables_for(run, op)
            tries = [(f"{n} was {label}", valid | {n: value}) for n, a in op.args.items() for label, value in wrong_values(a.type)]
            for n, a in op.args.items():
                kind = get_nullable_type(a.type)
                if is_input_object_type(kind) and isinstance(valid.get(n), dict):
                    for field, inner in kind.fields.items():
                        tries += [(f"{n}.{field} was {label}", valid | {n: valid[n] | {field: value}}) for label, value in wrong_values(inner.type)]
            # The document must name every argument, or a missing one isn't sent at all.
            for label, given in tries:
                r = ask(run, op, given)
                c.expect(run.contract.refused(r), f"{label}, but it was accepted")
            if not tries:
                raise Skip("the schema sets no rules for this one")
            c.note = f"{len(tries)} invalid values"


def run_security(run: Run) -> None:
    contract, target, send = run.contract, run.target, run.client.send
    signed_in = target.auth.type != "none"
    ready = []
    for op in contract.operations:
        try:
            ready.append((op, variables_for(run, op)))
        except Skip:
            pass
    reading = [(op, given) for op, given in ready if op.reads and not op.public]
    probe = min(reading, key=lambda pair: len(pair[1]), default=None)

    def turned_away(c, auth, description):
        if not signed_in:
            raise Skip("this target has no sign-in configured")
        # Without a schema rule to go by, a change is only tried where you gave an example.
        tested = [(op, given) for op, given in ready if not op.public and (op.reads or target.allow_writes)]
        if not tested:
            raise Skip("no operation can be called without examples")
        for op, given in tested:
            r = ask(run, op, given, auth=auth)
            c.expect(contract.refused(r), f"{op.name} with {description} was answered")
        private = sum(not op.public for op in contract.operations)
        c.note = f"{len(tested)} of {private} operations" if len(tested) < private else ""

    with run.check(SECURITY, "Every operation needs credentials", "List the ones meant for everyone under `public`.", "API2") as c:
        turned_away(c, None, "no credentials")
    with run.check(SECURITY, "Made-up credentials are refused", owasp="API2") as c:
        hardening.need_secret(run)
        turned_away(c, run.client.main.made_up(), "made-up credentials")

    if signed_in:
        with run.check(SECURITY, "Strangers can't see the schema", "It's a map of everything the API can do.", "API8") as c:
            r = send("POST", contract.endpoint, json_body={"query": "{ __schema { types { name } } }"}, auth=None)
            c.expect(not (isinstance(r.json, dict) and (r.json.get("data") or {}).get("__schema")), "anyone can list every type without signing in")

    if any(not op.reads for op in contract.operations):
        with run.check(SECURITY, "A link can't make changes", "Otherwise a page someone visits could change their data.", "API8") as c:
            r = send("GET", contract.endpoint, params={"query": "mutation { __typename }"})
            c.expect(not answered(r), "a mutation was accepted from a plain link (GET)")

    with run.check(SECURITY, "Hostile text is handled safely", "It should be refused or treated as plain text. It should never cause a crash or show how the system is built.", "API8") as c:
        places = [(op, given, n) for op, given in ready if op.reads or target.allow_writes for n, a in op.args.items() if get_named_type(a.type).name in ("String", "ID") and isinstance(given.get(n, ""), str)][:8]
        if not places:
            raise Skip("no operation takes text, or it needs examples first")
        for text in HOSTILE:
            for op, given, n in places:
                r = ask(run, op, given | {n: text})
                c.expect(r.status and r.status < 500, f"{text!r} as {n} in {op.name}: got {r.status or r.error}")
                c.expect(not LEAKS.search(r.response_body) and "stacktrace" not in r.response_body.lower(), f"{text!r} as {n} in {op.name}: the answer gives away internal details")

    with run.check(SECURITY, "Oversized queries are refused", "One short query can ask for millions of things.", "API4") as c:
        run.need_load()
        if probe is None:
            raise Skip("no query can be asked without examples")
        op, given = probe
        r = ask(run, op, given, document=op.document(given, copies=500))
        c.expect(contract.refused(r), "one request asked the same thing 500 times, and it was answered")
        circle = contract.going_round()
        if circle:
            op, path = circle
            rounds = max(1, 30 // len(path))
            chain = path * rounds
            r = ask(run, op, {}, document=f"query Check {{ {op.field_name} {{ {' { '.join(chain)} {{ __typename }} {'} ' * (len(chain) - 1)} }} }}")
            c.expect(contract.refused(r), f"a query {len(chain)} levels deep was answered")

    hardening.signatures(run, probe and (lambda auth: ask(run, *probe, auth=auth)))
    read = (lambda auth="main", headers=None, **extra: ask(run, *probe, auth=auth, headers=headers, **extra)) if probe else None
    slowed_down(run, read)
    hardening.shared(run, read)
    hardening.secrets_in_answers(run)
