"""Did the sign-in work at all? If not, every other result would be misleading."""
from __future__ import annotations

import re

from ..run import Run, Skip
from . import graphql, soap

NOT_LET_IN = re.compile(r"unauth|not auth|authenticat|sign.?in|log.?in|credential|forbidden|invalid.{0,10}(token|key)|security", re.IGNORECASE)
TRIES = 3
ADVICE = {
    "none": "It needs a sign-in, and none is set under auth in the target file",
    "certificate": "Check client_cert and client_key, and that the owner has registered the certificate",
    "signed": "Check the key, the secret, and that message matches the API's documentation exactly",
    "aws": "Check the key, the secret, region and service",
    "login": "The login itself worked, so check token_header, token_prefix, or whether it expects a cookie (keep: cookie)",
}


def attempts(run: Run):
    """A few requests that should work, and whether each was turned away."""
    contract = run.contract
    signed_in = run.target.auth.type != "none"
    if contract.kind == "rest":
        for op in contract.operations:
            if op.method == "GET" and op.name not in run.target.admin_only and op.path != run.target.health_path and not (signed_in and op.public):
                path, query, unknown = run.address(op)
                if not unknown:
                    r = run.client.send("GET", path, params=query)
                    yield r, r.status in (401, 403)
        return
    suite, send = (graphql.variables_for, graphql.ask) if contract.kind == "graphql" else (soap.values_for, soap.call)
    for op in contract.operations:
        if op.reads and not op.public:
            try:
                r = send(run, op, suite(run, op))
            except Skip:
                continue
            yield r, r.status in (401, 403) or (contract.refused(r) and bool(NOT_LET_IN.search(r.response_body)))


def problem(run: Run) -> str:
    """Why nothing can be tested, or an empty string if the sign-in seems to work."""
    auth, last = run.target.auth, None
    for count, (r, turned_away) in enumerate(attempts(run), 1):
        cut_off = r.status is None and auth.client_cert
        if not (turned_away or cut_off):
            return ""
        last = r
        if count == TRIES:
            break
    if last is None:
        return ""  # nothing can be tried safely, so there's nothing to go on
    advice = ADVICE.get(auth.type, "Check that the key or token is right, hasn't expired, and is for this system")
    answer = f"It answered {last.status}" if last.status else "It closed the connection"
    return f"{answer} to every request that was tried. {advice}."
