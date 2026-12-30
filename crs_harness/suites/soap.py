"""Checks for a SOAP service. Requests are built from the WSDL and answers are held to its schema."""
from __future__ import annotations

from lxml import etree

from .. import xmltools
from ..run import DATA, ENDPOINTS, SECURITY, Run, Skip
from . import hardening
from .fill import fill
from .security import HOSTILE, LEAKS, slowed_down

ENTITY = "harness-entity-text"


def call(run: Run, op, values: dict | None = None, *, raw: bytes | None = None, auth="main", headers=None, **options):
    """Send one operation, signed the way the target file says."""
    if raw is None:
        raw = etree.tostring(envelope(run, op, values or {}, auth))
    return run.client.send(
        "POST", run.contract.endpoint, raw=raw, auth=auth, operation=op.name, headers=run.contract.headers(op) | (headers or {}), **options
    )


def envelope(run: Run, op, values: dict, auth="main"):
    who = {"main": run.client.main, "other": run.client.other}.get(auth) if isinstance(auth, str) else None
    try:
        return run.contract.message(op, values, who if who and who.auth.type == "wsse" else None)
    except Exception as error:  # noqa: BLE001 - zeep raises many kinds
        raise Skip(f'the values under examples, "{op.name}", don\'t fit the WSDL: {error}') from None


def values_for(run: Run, op) -> dict:
    """The example. An operation that takes nothing doesn't need one."""
    given = run.target.examples.get(op.name)
    if given is None:
        content = xmltools.soap_content(run.contract.message(op, {})) if can_be_empty(run, op) else None
        if content is None or run.contract.faults_with(content):
            raise Skip(f"add values under examples, {op.name}, in the target file to test this")
        given = {}
    return fill(given, {})


def can_be_empty(run: Run, op) -> bool:
    try:
        run.contract.message(op, {})
        return True
    except Exception:  # noqa: BLE001 - it needs values
        return False


def need(run: Run, op) -> None:
    if not op.reads and not run.target.allow_writes:
        raise Skip("allow_writes is off, and this isn't listed under reads")


def answered(r) -> bool:
    content = xmltools.soap_content(xmltools.parse(r.response_body))
    return r.status == 200 and content is not None and not xmltools.is_fault(content)


def why_not(r) -> str:
    fault = r.data if isinstance(r.data, dict) else {}
    reason = fault.get("faultstring") or ""
    return r.summary + (f": {reason}"[:200] if isinstance(reason, str) and reason else "")


def run_calls(run: Run) -> None:
    for op in run.contract.operations:
        with run.check(ENDPOINTS, f"{op.name} answers") as c:
            need(run, op)
            r = call(run, op, values_for(run, op), auth=run.client.stranger if op.public else "main")
            c.expect(answered(r), f"expected an answer, but {why_not(r)}")


def run_data(run: Run) -> None:
    for op in run.contract.operations:
        with run.check(DATA, f"{op.name} refuses invalid values", "Each message breaks one rule in the WSDL's schema.") as c:
            need(run, op)
            tries = run.contract.broken(envelope(run, op, values_for(run, op)))
            if not tries:
                raise Skip("the schema sets no rules for this one")
            for label, raw in tries:
                c.expect(run.contract.refused(call(run, op, raw=raw)), f"{label}, but it was accepted")
            c.note = f"{len(tries)} invalid messages"


def run_security(run: Run) -> None:
    contract, target = run.contract, run.target
    signed_in = target.auth.type != "none"
    ready = []
    for op in contract.operations:
        try:
            need(run, op)
            ready.append((op, values_for(run, op)))
        except Skip:
            pass
    private = [(op, given) for op, given in ready if not op.public]
    probe = min(((op, g) for op, g in private if op.reads), key=lambda pair: len(pair[1]), default=None)

    def turned_away(c, auth, description):
        if not signed_in:
            raise Skip("this target has no sign-in configured")
        if not private:
            raise Skip("no operation can be called; add examples, and list the ones that only read under reads")
        for op, given in private:
            c.expect(contract.refused(call(run, op, given, auth=auth)), f"{op.name} with {description} was answered")
        total = sum(not op.public for op in contract.operations)
        c.note = f"{len(private)} of {total} operations" if len(private) < total else ""

    with run.check(SECURITY, "Every operation needs credentials", "List the ones meant for everyone under `public`.", "API2") as c:
        turned_away(c, None, "no credentials")
    if target.auth.type != "wsse":
        with run.check(SECURITY, "Made-up credentials are refused", owasp="API2") as c:
            hardening.need_secret(run)
            turned_away(c, run.client.main.made_up(), "made-up credentials")

    with run.check(SECURITY, "XML can't be used to reach other files", "A definition at the top of a message can make a careless reader open private files. SOAP forbids them.", "API8") as c:
        if not ready:
            raise Skip("no operation can be called without examples")
        for op, given in ready[:3]:
            message = envelope(run, op, given)
            for place in [e for e in xmltools.soap_content(message).iter() if isinstance(e.tag, str) and not len(e)][:10]:
                usual, place.text = place.text, "HARNESSENTITY"
                # Harmless: it only names a word. Refusing the definition is what matters.
                raw = f'<!DOCTYPE x [<!ENTITY t "{ENTITY}">]>'.encode() + etree.tostring(message).replace(b"HARNESSENTITY", b"&t;")
                place.text = usual
                r = call(run, op, raw=raw)
                c.expect(contract.refused(r) and ENTITY not in r.response_body, f"{op.name} read a definition it should have refused")

    with run.check(SECURITY, "Broken requests are refused cleanly", "Nonsense should get a clear refusal, not a crash.", "API8") as c:
        if not ready:
            raise Skip("no operation can be called without examples")
        op = ready[0][0]
        for label, raw in (("cut-off XML", b"<soap:Envelope"), ("a plain word", b"hello"), ("an empty message", b"")):
            r = call(run, op, raw=raw)
            c.expect(contract.refused(r) and not LEAKS.search(r.response_body), f"it was sent {label}: expected a fault or a 4xx, got {r.status or r.error}")

    with run.check(SECURITY, "Hostile text is handled safely", "It should be refused or treated as plain text. It should never cause a crash or show how the system is built.", "API8") as c:
        places = [(op, given, n) for op, given in ready for n, v in given.items() if isinstance(v, str)][:8]
        if not places:
            raise Skip("no operation takes text, or it needs examples first")
        for text in HOSTILE:
            for op, given, n in places:
                r = call(run, op, given | {n: text})
                c.expect(r.status and (r.status < 500 or contract.refused(r)), f"{text!r} as {n} in {op.name}: got {r.status or r.error}")
                c.expect(not LEAKS.search(r.response_body), f"{text!r} as {n} in {op.name}: the answer gives away internal details")

    hardening.signatures(run, probe and (lambda auth: call(run, *probe, auth=auth)))
    read = (lambda auth="main", headers=None, **extra: call(run, *probe, auth=auth, headers=headers, **extra)) if probe else None
    slowed_down(run, read)
    hardening.shared(run, read)
    hardening.secrets_in_answers(run)
