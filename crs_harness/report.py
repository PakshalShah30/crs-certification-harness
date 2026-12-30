"""Writes one self-contained report: HTML for people, Markdown and JSON for tools.

Everything that came from the API is escaped. Some checks send script tags on
purpose, and those must show up in the report as text.
"""
from __future__ import annotations

import json
import shlex
from html import escape
from pathlib import Path

from .certificate import fingerprint
from .history import Changes, PastRun
from .signin import SIGNED
from .run import CATEGORIES, Check, Run

WORDS = {"pass": "Passed", "fail": "Failed", "error": "Failed", "skip": "Not tested"}
BODY_LIMIT = 1500


def pretty(body: str) -> str:
    try:
        body = json.dumps(json.loads(body), indent=2, ensure_ascii=False)
    except ValueError:
        pass
    return body if len(body) <= BODY_LIMIT else body[:BODY_LIMIT] + "\n... shortened"


def as_curl(exchange) -> str:
    parts = ["curl", "-i", "-X", exchange.method, shlex.quote(exchange.url)]
    names = {k.lower() for k in exchange.request_headers}
    if exchange.sign_in in SIGNED:
        parts.append('-H "$SIGNATURE_HEADERS"')  # each request needs its own, so these can't be copied
    elif exchange.sign_in == "basic":
        parts.append('-u "$USERNAME:$PASSWORD"')
    elif "authorization" in names:
        parts.append('-H "Authorization: Bearer $TOKEN"')
    elif "x-api-key" in names:
        parts.append('-H "X-API-Key: $API_KEY"')
    elif "cookie" in names:
        parts.append('-H "Cookie: $COOKIE"')
    if exchange.request_args:
        parts.append(exchange.request_args)
    elif exchange.request_body:
        parts += ["-H 'Content-Type: application/json'", "-d", shlex.quote(exchange.request_body)]
    return " ".join(parts)


def headline(run: Run, surprises: list[Check]) -> str:
    ran = run.count("pass") + len(run.failures)
    if run.planted:
        caught = sum(bool(p.caught_by) for p in run.planted)
        return f"{caught} of {len(run.planted)} planted failures were caught. This was a test of the checks, not of the API. The results below are from the API without them."
    if run.verdict == "NOT TESTED":
        return "Nothing could be tested with these settings."
    if run.verdict == "PASS":
        text = f"All {ran} checks passed."
    else:
        text = f"{len(run.failures)} of {ran} checks failed."
        if run.target.known_defects and not surprises:
            text += " Every failure matches a defect this API is known to have."
        elif run.target.known_defects:
            text += f" {len(surprises)} of them don't match any known defect."
    skipped = run.count("skip")
    if skipped:
        text += f" {skipped} {'check was' if skipped == 1 else 'checks were'} not tested, so this is not a full certification."
    return text


def facts(run: Run) -> list[tuple[str, str]]:
    return [
        ("System tested", run.target.name),
        ("Address", run.client.base_url if not run.target.mock else "Started by the harness on this computer"),
        ("Date", run.started.strftime("%d %B %Y, %H:%M UTC")),
        ("Contract", f"{run.contract.title}, version {run.contract.version}"),
        ("Requests", f"{len(run.exchanges)}, in {(run.finished - run.started).total_seconds():.0f} seconds"),
        ("Checks run by", "Python, with Newman for the booking flow" if run.engine == "newman" else "Python"),
    ]


def coverage(run: Run) -> list[tuple[str, list[str], list[str]]]:
    rows = []
    for op in run.contract.operations:
        seen = run.contract.seen[op.name]
        rows.append((op.name, [f"{code} ({n})" for code, n in sorted(seen.items())], sorted(set(op.responses) - set(seen))))
    return rows


# -- HTML ------------------------------------------------------------------

OWASP = [
    ("API1", "Seeing someone else's records", "Records with no address of their own, and ones shared in unusual ways"),
    ("API2", "Weak sign-in", "Password guessing, password resets and account recovery"),
    ("API3", "Seeing or setting fields you shouldn't", "Fields that are private in your business but have ordinary names"),
    ("API4", "No limits on use", "What a sustained attack from many places would do"),
    ("API5", "Using functions meant for others", "Whether every role can do only what it should"),
    ("API6", "Abusing a normal process", "Buying up stock, mass bookings or fake sign-ups. Only someone who knows the business can judge"),
    ("API7", "Making the server fetch private addresses", "Redirects and unusual ways to write an address"),
    ("API8", "Unsafe settings", "Servers, cloud accounts and networks behind the API"),
    ("API9", "Forgotten versions and pages", "Old versions and test systems at other addresses"),
    ("API10", "Trusting other companies' APIs", "How the API treats bad data from the services it calls"),
]


def owasp_rows(run: Run) -> list[tuple[str, str, str]]:
    """What was looked at for each of the OWASP API Security Top 10 (2023), and what wasn't."""
    rows = []
    for code, title, left in OWASP:
        checks = [c for c in run.checks if c.owasp == code]
        failed = sum(c.status in ("fail", "error") for c in checks)
        passed = sum(c.status == "pass" for c in checks)
        found = f"{failed} failed" if failed else f"{passed} passed" if passed else "Not tested"
        rows.append((f"{code}: {title}", found, left))
    return rows


CSS = """
:root{--paper:#faf7f0;--card:#fffdf8;--ink:#1f2a44;--soft:#545e78;--rule:#ddd6c6;--brass:#855a18;--bad:#a5281b;--good:#1f6b45}
*{box-sizing:border-box}body{overflow-wrap:anywhere;margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:980px;margin:auto;padding:40px 24px 80px}h1,h2,h3{font-family:Georgia,"Times New Roman",serif;font-weight:500;line-height:1.2;margin:0;overflow-wrap:anywhere}
h1{font-size:34px}h2{font-size:26px;margin:56px 0 16px;padding-top:20px;border-top:1px solid var(--rule)}h3{font-size:19px}p{margin:8px 0}
header{display:flex;gap:16px;align-items:center;margin-bottom:32px}header b{width:44px;height:44px;border-radius:8px;background:var(--ink);color:var(--paper);display:grid;place-items:center;font-family:Georgia,serif}
.verdict{color:#fff;border-radius:8px;padding:28px 32px;background:var(--soft)}.verdict.PASS{background:var(--good)}.verdict.FAIL{background:var(--bad)}.verdict.TEST{background:#855a18}
.verdict strong{display:block;font:500 46px/1.1 Georgia,serif}.verdict p{font-size:19px;margin:10px 0 0;max-width:44em}
dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px 28px;margin:28px 0 0}dt{color:var(--soft);font-size:14px}dd{margin:0;overflow-wrap:anywhere}
.two{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:32px;align-items:start}.two h3{margin:0 0 6px}.two ul{margin:0 0 16px;padding-left:20px}
svg text{fill:var(--soft);font:13px system-ui,sans-serif}
.groups{display:grid;gap:10px}.group{display:grid;grid-template-columns:130px minmax(0,1fr) 210px;gap:16px;align-items:center}.bar{display:flex;height:14px;border-radius:4px;overflow:hidden;gap:2px}
.bar i{display:block}.pass{background:var(--good)}.fail{background:var(--bad)}.skip{background:var(--rule)}
.finding{background:var(--card);border:1px solid var(--rule);border-radius:8px;padding:20px 24px;margin:14px 0;break-inside:avoid}.finding ul{margin:10px 0;padding-left:20px}.finding li{overflow-wrap:anywhere}
.soft{color:var(--soft);font-size:15px}.tag{color:var(--brass);font-weight:600;font-size:15px}
table{border-collapse:collapse;width:100%;font-size:15px}th,td{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid var(--rule);vertical-align:top;overflow-wrap:anywhere}th{font-weight:600;color:var(--soft)}
td[class^=r-],.tight{white-space:nowrap}td.r-pass{color:var(--good)}td.r-fail,td.r-error{color:var(--bad);font-weight:600}td.r-skip{color:var(--soft)}
summary{cursor:pointer;padding:8px 0;font-weight:600}pre{background:#1b2033;color:#ece7da;border-radius:6px;padding:14px 16px;overflow:auto;max-height:340px;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0 14px}
.sign td{height:52px}footer{margin-top:48px;color:var(--soft);font-size:14px}a{color:inherit}
@media(max-width:700px){dl{grid-template-columns:repeat(2,minmax(0,1fr))}.two{grid-template-columns:minmax(0,1fr)}.group{grid-template-columns:1fr;gap:4px}.verdict{padding:22px}h1{font-size:27px}}
@media print{body{background:#fff}main{padding:0;max-width:none}pre{max-height:none;background:#fff;color:#000;border:1px solid #bbb}.log{display:none}.verdict,.bar i{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def trend_svg(past: list[PastRun]) -> str:
    width, height, left, right, top, bottom = 540, 210, 42, 24, 26, 34
    span = max(len(past) - 1, 1)
    points = [
        (left + (width - left - right) * (i / span if len(past) > 1 else 0.5), top + (height - top - bottom) * (1 - p.pass_rate / 100))
        for i, p in enumerate(past)
    ]
    parts = []
    for value in (0, 50, 100):
        y = top + (height - top - bottom) * (1 - value / 100)
        parts.append(f'<path d="M{left} {y:.1f}H{width - right}" stroke="#ddd6c6"/><text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end">{value}%</text>')
    parts.append(f'<polyline fill="none" stroke="#1f2a44" stroke-width="2.5" points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in points)}"/>')
    every = max(1, len(past) // 6)
    for i, ((x, y), p) in enumerate(zip(points, past)):
        color = "#1f6b45" if p.verdict == "PASS" else "#a5281b"
        title = escape(f"{p.started[:16].replace('T', ' ')}: {p.passed} passed, {p.failed} failed" + (f" ({p.label})" if p.label else ""))
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="{color}"><title>{title}</title></circle>')
        if i % every == 0 or i == len(past) - 1:
            below = y < top + 14
            parts.append(f'<text x="{x:.1f}" y="{y + (22 if below else -11):.1f}" text-anchor="middle">{p.pass_rate:.0f}%</text>')
            parts.append(f'<text x="{x:.1f}" y="{height - 8}" text-anchor="middle">{"now" if i == len(past) - 1 else "#" + str(p.id)}</text>')
    label = escape(f"Pass rate over {len(past)} runs, from {past[0].pass_rate:.0f}% to {past[-1].pass_rate:.0f}%")
    return f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="{label}">{"".join(parts)}</svg>'


def trend_html(past: list[PastRun], changes: Changes | None) -> str:
    if len(past) < 2 or changes is None:
        return "<p>This is the first run saved for this system. Run it again after a change to see what improved.</p>"

    def listed(title, names):
        items = "".join(f"<li>{escape(n)}</li>" for n in names[:8])
        more = f"<li>and {len(names) - 8} more</li>" if len(names) > 8 else ""
        return f"<h3>{title}</h3><ul>{items}{more}</ul>" if names else ""

    text = listed("New problems", changes.new) + listed("Fixed since last time", changes.fixed)
    if changes.still:
        text += f"<p>{len(changes.still)} failing before and still failing.</p>"
    return f'<div class="two"><div>{trend_svg(past)}</div><div>{text or "<p>Nothing changed since the last run.</p>"}</div></div>'


def planted_html(run: Run) -> str:
    if not run.planted:
        return ""
    rows = "".join(
        f"<tr><td>{escape(p.name)}<div class=soft>{escape(p.on)}</div></td><td class='r-{'pass' if p.caught_by else 'fail'}'>{planted_result(p)}</td>"
        f"<td>{escape('; '.join(p.caught_by[:4]))}</td></tr>"
        for p in run.planted
    )
    return f"<h2>Planted failures</h2><table><thead><tr><th>Failure</th><th>Result</th><th>Checks that noticed</th></tr></thead><tbody>{rows}</tbody></table>"


def planted_result(planted) -> str:
    if planted.caught_by:
        return "Caught"
    return "Missed" if planted.used else "Never came up"


def exchange_html(exchange) -> str:
    answer = f"Status {exchange.status}" if exchange.status else f"No answer: {exchange.error}"
    tried = f", after {exchange.attempts} attempts" if exchange.attempts > 1 else ""
    retry_after = next((v for k, v in exchange.response_headers.items() if k.lower() == "retry-after"), "")
    extra = f"\nRetry-After: {retry_after}" if retry_after else ""
    return (
        f"<details><summary>{escape(exchange.summary)}</summary><p class=soft>Try it yourself</p><pre>{escape(as_curl(exchange))}</pre>"
        f"<p class=soft>{escape(answer + tried)}</p><pre>{escape((pretty(exchange.response_body) or '(empty)') + extra)}</pre></details>"
    )


def render_html(run: Run, past: list[PastRun], changes: Changes | None, surprises: list[Check]) -> str:
    known = run.target.known_defects
    groups, tables, findings = [], [], []
    for category in CATEGORIES:
        checks = [c for c in run.checks if c.category == category]
        if not checks:
            continue
        n = {s: sum(c.status in ks for c in checks) for s, ks in (("pass", ["pass"]), ("fail", ["fail", "error"]), ("skip", ["skip"]))}
        bar = "".join(f'<i class="{s}" style="flex:{v}"></i>' for s, v in n.items() if v)
        words = ", ".join(f"{v} {w}" for v, w in ((n["pass"], "passed"), (n["fail"], "failed"), (n["skip"], "not tested")) if v)
        groups.append(f'<div class="group"><span>{category}</span><div class="bar">{bar}</div><span class="soft">{words}</span></div>')
        rows = "".join(
            f'<tr><td>{escape(c.name)}<div class="soft">{escape(c.note)}</div></td><td class="r-{c.status}">{WORDS[c.status]}</td></tr>' for c in checks
        )
        tables.append(f"<h3 style='margin:28px 0 6px'>{category}</h3><table><thead><tr><th>Check</th><th style='width:110px'>Result</th></tr></thead><tbody>{rows}</tbody></table>")
    for c in run.failures:
        tags = "".join(f'<p class="tag">Known defect {escape(d)}: {escape(known[d]["title"])}</p>' for d in c.defects)
        problems = "".join(f"<li>{escape(p)}</li>" for p in c.problems[:8]) + (f"<li>and {len(c.problems) - 8} more</li>" if len(c.problems) > 8 else "")
        evidence = "".join(exchange_html(run.exchanges[i]) for i in c.evidence[:3])
        why = f'<p class="soft">{escape(c.why)}</p>' if c.why else ""
        findings.append(f'<article class="finding"><h3>{escape(c.name)}</h3><p class="soft">{c.category}</p>{why}<ul>{problems}</ul>{tags}{evidence}</article>')

    cover = "".join(
        f"<tr><td>{escape(name)}</td><td>{', '.join(seen) or 'none'}</td><td>{', '.join(missing) or 'none'}</td></tr>" for name, seen, missing in coverage(run)
    )
    open_ended = f"<p>{'Schemas that refer to themselves were only checked one level deep' if run.contract.kind == 'rest' else 'Not checked strictly'}: {escape(', '.join(sorted(run.contract.unchecked)))}.</p>" if run.contract.unchecked else ""
    extra = "".join(f"<li>{escape(name)}: {escape(', '.join(sorted(fields)))}</li>" for name, fields in run.contract.extra_fields.items())
    log = "".join(
        f"<tr><td>{i}</td><td>{escape(e.operation or f'{e.method} {e.path}')}</td><td>{e.status or escape(e.error)}</td><td>{e.elapsed_ms} ms</td><td>{e.attempts}</td></tr>"
        for i, e in enumerate(run.exchanges, 1)
    )
    left = (
        f'<p>These test records could not be removed and need cleaning up by hand: {escape(", ".join(run.left_behind))}.</p>' if run.left_behind else ""
    )
    owasp = "".join(f"<tr><td>{escape(risk)}</td><td class=tight>{found}</td><td>{escape(left)}</td></tr>" for risk, found, left in owasp_rows(run))
    security = (
        "<h2>Security, and what still needs a person</h2><p>These are the ten risks in the OWASP API Security Top 10 (2023). "
        "The checks look for well-known mistakes. They don't replace a penetration test, where a person tries to break in.</p>"
        f"<table><thead><tr><th>Risk</th><th class=tight>Checks here</th><th>Still for a person</th></tr></thead><tbody>{owasp}</tbody></table>"
        if any(c.owasp for c in run.checks) else ""
    )  # fmt: skip
    fact_list = "".join(f"<div><dt>{k}</dt><dd>{escape(v)}</dd></div>" for k, v in facts(run))
    today = run.started.strftime("%d %B %Y")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(run.verdict)}: {escape(run.target.name)}, {escape(run.target.title)}</title><style>{CSS}</style></head><body><main>
<header><b aria-hidden="true">PS</b><h1>{escape(run.target.title)}</h1></header>
<section class="verdict {run.verdict.split()[0]}"><strong>{run.verdict}</strong><p>{escape(headline(run, surprises))}</p></section>
<dl>{fact_list}</dl>{left}{planted_html(run)}
<h2>Results by area</h2><div class="groups">{"".join(groups)}</div>
{"" if run.planted else "<h2>Progress</h2>" + trend_html(past, changes)}
{"<h2>What needs fixing</h2>" + "".join(findings) if findings else ""}
<h2>Every check</h2>{"".join(tables)}
<h2>How much of the contract was exercised</h2><p>Every response was compared with the contract. The last column shows documented answers that never came up.</p>
<table><thead><tr><th>Endpoint</th><th>Answers seen</th><th>Never seen</th></tr></thead><tbody>{cover}</tbody></table>
{"<p>Fields the contract doesn't mention:</p><ul>" + extra + "</ul>" if extra else ""}
{open_ended}
{security}
<section class="log"><h2>Request log</h2><details><summary>Show all {len(run.exchanges)} requests</summary><table><thead><tr><th>#</th><th>Request</th><th>Status</th><th>Time</th><th>Attempts</th></tr></thead><tbody>{log}</tbody></table></details></section>
<h2>Sign-off</h2><table class="sign"><thead><tr><th>Role</th><th>Name</th><th>Signature</th><th>Date</th></tr></thead><tbody>
<tr><td>Certification engineer</td><td>{escape(run.target.prepared_by)}</td><td></td><td></td></tr><tr><td>Partner representative</td><td></td><td></td><td></td></tr></tbody></table>
<footer>Generated on {today} by the <a href="https://github.com/PakshalShah30/crs-certification-harness">CRS Certification Harness</a> from recorded requests and responses. Credentials are hidden.</footer>
</main></body></html>
"""


# -- Markdown and JSON -----------------------------------------------------


def cell(text: str) -> str:
    return escape(text, quote=False).replace("|", "\\|").replace("\n", " ")


def render_markdown(run: Run, past: list[PastRun], changes: Changes | None, surprises: list[Check]) -> str:
    lines = [f"# {cell(run.target.title)}", "", f"**{run.verdict}.** {headline(run, surprises)}", ""]
    lines += [f"- **{k}:** {cell(v)}" for k, v in facts(run)]
    if run.planted:
        lines += ["", "## Planted failures", "", "| Failure | Result | Checks that noticed |", "|---|---|---|"]
        lines += [f"| {cell(p.name)} | {planted_result(p)} | {cell('; '.join(p.caught_by[:4]))} |" for p in run.planted]
    lines += ["", "## Results by area", "", "| Area | Passed | Failed | Not tested |", "|---|---|---|---|"]
    for category in CATEGORIES:
        checks = [c for c in run.checks if c.category == category]
        if checks:
            failed = sum(c.status in ("fail", "error") for c in checks)
            lines.append(f"| {category} | {sum(c.status == 'pass' for c in checks)} | {failed} | {sum(c.status == 'skip' for c in checks)} |")
    if changes and len(past) > 1:
        lines += ["", "## Progress", "", "Pass rate by run: " + ", ".join(f"{p.pass_rate:.0f}%" for p in past), ""]
        for title, names in (("New problems", changes.new), ("Fixed", changes.fixed), ("Still failing", changes.still)):
            lines.append(f"- **{title}:** {len(names)}" + (f" ({cell('; '.join(names[:6]))}{', ...' if len(names) > 6 else ''})" if names else ""))
    if run.failures:
        lines += ["", "## What needs fixing"]
        for c in run.failures:
            lines += ["", f"### {cell(c.name)}", ""] + [f"- {cell(p)}" for p in c.problems[:8]]
            lines += [f"- Known defect {d}: {cell(run.target.known_defects[d]['title'])}" for d in c.defects]
    lines += ["", "## Every check", "", "| Area | Check | Result | Notes |", "|---|---|---|---|"]
    lines += [f"| {c.category} | {cell(c.name)} | {WORDS[c.status]} | {cell(c.note)} |" for c in run.checks]
    if any(c.owasp for c in run.checks):
        lines += ["", "## Security, and what still needs a person", "", "| Risk (OWASP API Security Top 10, 2023) | Checks here | Still for a person |", "|---|---|---|"]
        lines += [f"| {cell(risk)} | {found} | {cell(left)} |" for risk, found, left in owasp_rows(run)]
    lines += ["", "## Contract coverage", "", "| Endpoint | Answers seen | Never seen |", "|---|---|---|"]
    lines += [f"| {name} | {', '.join(seen) or 'none'} | {', '.join(missing) or 'none'} |" for name, seen, missing in coverage(run)]
    return "\n".join(lines) + "\n"


def as_data(run: Run, changes: Changes | None) -> dict:
    result = {
        "target": run.target.name,
        "address": run.client.base_url if not run.target.mock else "bundled API",
        "started": run.started.isoformat(timespec="seconds"),
        "verdict": run.verdict,
        "full_run": run.full,
        "pass_rate": round(run.pass_rate, 1),
        "requests": len(run.exchanges),
        "contract": run.contract.title,
        "contract_version": run.contract.version,
        "engine": run.engine,
        "prepared_by": run.target.prepared_by,
        "planted": [{"name": p.name, "result": planted_result(p), "caught_by": p.caught_by} for p in run.planted],
        "changes": vars(changes) if changes else None,
        "left_behind": run.left_behind,
        "checks": [
            {k: getattr(c, k) for k in ("id", "name", "category", "status", "problems", "note", "assertions", "defects")} for c in run.checks
        ],
    }
    return result | {"fingerprint": fingerprint(result)}


def write(run: Run, folder: Path, past: list[PastRun], changes: Changes | None, surprises: list[Check]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    page = folder / "certification-report.html"
    page.write_text(render_html(run, past, changes, surprises), encoding="utf-8")
    page.with_suffix(".md").write_text(render_markdown(run, past, changes, surprises), encoding="utf-8")
    page.with_suffix(".json").write_text(json.dumps(as_data(run, changes), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return page
