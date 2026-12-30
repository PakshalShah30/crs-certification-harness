"""Command line.

    crs-harness init my-api                 make starter files to edit
    crs-harness run                         certify the bundled hotel API
    crs-harness run --target target.yaml    certify your own API
    crs-harness run --target target.yaml --plant planted.yaml
                                            see whether your checks notice failures
    crs-harness login --target target.yaml  sign in, for APIs that need a person
    crs-harness certificate                 redo the certificate after editing its HTML
    crs-harness history                     list past runs
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, certificate, report
from .config import ROOT, ConfigError, load_target
from .contract import Contract, ContractError
from .graphql_api import GraphQLContract
from .history import History
from .mock_server import DEMO, mock_server
from .planted import load_planted
from .run import CATEGORIES, CONCURRENCY, CONTRACT, DATA, ENDPOINTS, FUNCTIONAL, SECURITY, YOURS, Run, slug
from .signin import PERSONAL, SIGNED, Credentials, SignInError
from .soap_api import SoapContract
from .suites import access, any_api, booking_flow, concurrency, contract, data, graphql, postman, security, soap, your_checks

PASSED, FAILED, BAD_SETUP, UNREACHABLE = 0, 1, 2, 3
STARTER_FILES = {
    "target.yaml": "starter/target.yaml",
    "checks.yaml": "starter/checks.yaml",
    "planted.yaml": "starter/planted.yaml",
    "certificate.html": "templates/certificate.html",
}
DEFAULT_TARGET = ROOT / "targets" / "bundled-mock.yaml"
DEFAULT_HISTORY = Path("history", "runs.db")


def choose_engine(wanted: str, target) -> str:
    if wanted == "auto":
        # Newman doesn't retry, so real networks get the Python version.
        steady = target.mock and not target.mock.flaky_every
        return "newman" if steady and postman.find_newman() else "python"
    if wanted == "newman" and (target.auth.type in SIGNED or target.auth.query or target.auth.client_cert):
        raise ConfigError("Newman can't use this kind of sign-in here. Leave out --engine newman")
    if wanted == "newman" and not postman.find_newman():
        raise ConfigError("Newman isn't installed. Run `npm install newman`, or use --engine python")
    return wanted


def read_contract(target):
    """The right kind of contract, going by the target file or else by the spec itself."""
    source, kind = target.spec_source, target.kind
    name = str(source).lower().split("?")[0]
    if not kind:
        wsdl = name.endswith(".wsdl") or str(source).lower().endswith("?wsdl")
        kind = "soap" if wsdl else "graphql" if name.endswith((".graphql", ".graphqls", ".gql")) or source == "introspection" else "rest"
    credentials = Credentials(target.auth, target.base_url, target.timeout, set(), str(target.find(target.ca_file)) if target.ca_file else True)
    session = credentials.session(credentials.verify)
    remote = str(source).startswith(("http://", "https://"))
    if kind == "rest":
        try:
            contract = Contract(source, target.undocumented_ok)
        except ContractError:
            if not remote or target.auth.type == "none" and not target.ca_file:
                raise
            contract = Contract(source, target.undocumented_ok, session)  # some keep even the contract behind the sign-in
        if target.auth.type != "none" and contract.assume_private(target.public, target.health_path):
            print("The contract doesn't say what needs signing in, so everything is expected to. List exceptions under public.")
        return contract
    if kind == "graphql":
        endpoint = target.endpoint or "/graphql"
        return GraphQLContract(source, endpoint, address=target.base_url.rstrip("/") + endpoint, session=session, timeout=target.timeout, public=target.public)
    return SoapContract(source, port=target.port, endpoint=target.endpoint, session=session, timeout=target.timeout, reads=target.reads, public=target.public)


def prepare(args):
    target = load_target(args.target)
    if target.mock:
        for name, value in DEMO.items():
            os.environ.setdefault(name, value)
        if getattr(args, "defects", None) is not None:
            target.mock.defects = args.defects
        active = str(target.mock.defects)
        if active != "all":
            keep = set() if active == "none" else {n.strip() for n in active.split(",")}
            target.known_defects = {k: v for k, v in target.known_defects.items() if k.rsplit("-", 1)[-1] in keep}
    problems = target.problems()
    if problems:
        raise ConfigError(f"{args.target} can't be used yet:\n  - " + "\n  - ".join(problems))
    if target.checks:
        your_checks.load_checks(target.find(target.checks))
    spec = read_contract(target)
    if spec.is_crs:
        missing = [name for name in ("property_id", "rate_id", "room_type") if not getattr(target.data, name)]
        if missing:
            raise ConfigError(f"{args.target} needs a record that is safe to book: data.{', data.'.join(missing)}")
        target.params = {"property_id": target.data.property_id, "reservation_id": target.data.unknown_reservation_id} | target.params
    return target, spec


def certify(run: Run, areas: set[str]) -> None:
    if run.contract.is_crs:
        checkin, checkout = run.stay()
        run.target.params = {"checkin": checkin, "checkout": checkout} | run.target.params
        flow = postman.run if run.engine == "newman" else booking_flow.run
        suites = [(FUNCTIONAL, flow), (DATA, data.run), (CONCURRENCY, concurrency.run)]
    else:
        suites = {
            "rest": [(ENDPOINTS, any_api.run_reading), (DATA, any_api.run_data)],
            "graphql": [(ENDPOINTS, graphql.run_reading), (DATA, graphql.run_data)],
            "soap": [(ENDPOINTS, soap.run_calls), (DATA, soap.run_data)],
        }[run.contract.kind]
    if run.target.checks:
        suites.insert(0, (YOURS, your_checks.run))
    suites += [(SECURITY, {"graphql": graphql.run_security, "soap": soap.run_security}.get(run.contract.kind, security.run)), (CONTRACT, contract.run)]
    for area, suite in suites:
        if area in areas:
            run.log(f"\n{area}")
            suite(run)
            if area != CONTRACT:
                run.clean_up()
    run.finished = datetime.now(timezone.utc)
    run.checks.sort(key=lambda c: CATEGORIES.index(c.category))


def plant(baseline: Run, failure, areas: set[str]) -> None:
    """Repeat the run with one failure in place, and see which checks change their mind.

    One at a time, and compared with a run that had none, so a check is never
    credited with noticing something else.
    """
    print(f"\nPlanting: {failure.name}")
    run = Run(baseline.target, baseline.contract.fresh(), log=lambda *_: None)
    run.client.planted = [failure]
    certify(run, areas)
    was_passing = {c.id for c in baseline.checks if c.status == "pass"}
    failure.caught_by = [c.name for c in run.failures if c.id in was_passing]
    print(f"  {report.planted_result(failure)}" + (f" by {'; '.join(failure.caught_by[:3])}" if failure.caught_by else ""))


def command_run(args) -> int:
    target, spec = prepare(args)
    areas = {a for a in CATEGORIES if not args.only or slug(a) in args.only}
    with mock_server(target.mock) if target.mock else nullcontext(target.base_url) as address:
        target.base_url = address
        run = Run(target, spec)
        run.full = not args.only
        planted = load_planted(args.plant) if args.plant else []
        # Newman talks to the API by itself, so its answers can't be altered.
        run.engine = "python" if planted or not spec.is_crs else choose_engine(args.engine, target)
        print(f"Certifying {target.name} at {address}")
        # A service that asks for certificates won't talk to us at all without one.
        first = run.client.send("GET", target.health_path, auth="main" if target.auth.client_cert else None)
        if first.status is None:
            print(f"\nCouldn't reach it: {first.error}", file=sys.stderr)
            if first.error == "SSLError" or target.auth.client_cert:
                print("Check your connection, then ca_file, and client_cert if the service asks for a certificate.", file=sys.stderr)
            return UNREACHABLE
        try:
            run.client.main.headers()
            refused = "" if target.mock else access.problem(run)
        except SignInError as error:
            refused = str(error)
        if refused:
            print(f"\nCouldn't sign in. {refused[0].upper() + refused[1:]}", file=sys.stderr)
            print("Nothing was tested, so this says nothing about the API itself.", file=sys.stderr)
            return UNREACHABLE
        certify(run, areas)
        for failure in planted:
            plant(run, failure, areas)
        run.planted = planted

    surprises, missed = run.match_known_defects()
    past, changes = [], None
    if run.full and not run.planted and not args.no_history:
        with History(args.history) as history:
            run_id = history.save(run, args.label)
            past, changes = history.runs(target.name), history.changes(target.name, run_id)
    folder = Path(args.out) if args.out else Path("reports", "" if target.mock else target.slug)
    page = report.write(run, folder, past, changes, surprises)

    print(f"\n{run.verdict}. {report.headline(run, surprises)}")
    if changes:
        print(f"Since the last run: {len(changes.new)} new, {len(changes.fixed)} fixed, {len(changes.still)} still failing.")
    for name in sorted(set(target.accepted) - {c.name for c in run.checks}):
        if run.full:
            print(f"Under accepted, no check is called: {name}")
    if run.left_behind:
        print(f"Couldn't remove these test records: {', '.join(run.left_behind)}")
    print(f"Report: {page}")
    if run.planted:
        return PASSED if all(p.caught_by for p in run.planted) else FAILED
    issue_certificate(page.with_suffix(".json"), target.find(target.certificate) if target.certificate else None, folder / "certificate.html")

    if args.expect_defects:
        for check in surprises:
            print(f"Unexpected failure: {check.name}", file=sys.stderr)
        for defect in missed:
            print(f"Known defect not caught: {defect}", file=sys.stderr)
        return FAILED if surprises or missed else PASSED
    if args.fail_on_new and changes:
        return FAILED if changes.new else PASSED
    return PASSED if run.verdict == "PASS" else FAILED


def issue_certificate(result: Path, template: Path | None, out: Path) -> bool:
    """Write the certificate, or remove an old one that no longer applies."""
    try:
        html = certificate.render(json.loads(result.read_text(encoding="utf-8")), template)
    except ConfigError:
        out.unlink(missing_ok=True)  # it was for an earlier run
        raise
    except certificate.NotEarned as reason:
        out.unlink(missing_ok=True)
        print(f"No certificate, because {reason}.")
        return False
    out.write_text(html, encoding="utf-8")
    print(f"Certificate: {out}")
    return True


def command_certificate(args) -> int:
    saved = [Path(args.result)] if args.result else list(Path("reports").rglob("certification-report.json"))
    result = max((path for path in saved if path.is_file()), key=lambda path: path.stat().st_mtime, default=None)
    if result is None:
        raise ConfigError(f"no saved results at {args.result or 'reports/'}. Run a certification first, or use --result")
    out = Path(args.out) if args.out else result.with_name("certificate.html")
    template = Path(args.template) if args.template else None
    if template and out.resolve() == template.resolve():
        raise ConfigError("the certificate would replace your template. Choose another name with --out")
    return PASSED if issue_certificate(result, template, out) else FAILED


def command_init(args) -> int:
    folder = Path(args.folder)
    existing = [name for name in STARTER_FILES if (folder / name).exists()]
    if existing:
        raise ConfigError(f"{folder} already has {', '.join(existing)}, and nothing was changed")
    folder.mkdir(parents=True, exist_ok=True)
    for name, source in STARTER_FILES.items():
        shutil.copyfile(ROOT / source, folder / name)
        print(f"  {folder / name}")
    print("Next: add your OpenAPI file, fill in target.yaml, then run\n  crs-harness check --target " + str(folder / "target.yaml"))
    return PASSED


def command_check(args) -> int:
    target, spec = prepare(args)
    what = {"rest": "endpoints", "graphql": "queries and mutations", "soap": "operations"}[spec.kind]
    print(f"{target.name}: ready. {len(spec.operations)} {what} in contract version {spec.version}.")
    limits = [
        (not target.allow_writes, "allow_writes is off, so nothing that changes data will run"),
        (not target.allow_load, "allow_load is off, so nothing that sends many requests at once will run"),
        (spec.is_crs and target.last_room is None, "no last_room, so double-booking won't be tested"),
        (target.auth.type == "none", "no sign-in, so most security checks won't run"),
        (spec.kind == "rest" and target.auth.type != "none" and target.second_partner is None, "no second_partner, so separation between accounts won't be tested"),
        (not spec.is_crs and not target.checks, "no checks file, so only the contract's own rules will be tested"),
        (target.rate_limit is None, "no rate_limit, so rate limiting won't be tested"),
    ]
    for applies, text in limits:
        if applies:
            print(f"  - {text}")
    return PASSED


def person(args) -> Credentials:
    target = load_target(args.target)
    auth = target.second_partner if args.second else target.auth
    if auth is None or auth.type not in PERSONAL:
        raise ConfigError(f"{'second_partner' if args.second else 'auth'} in {args.target} doesn't need a person. Only the types browser and device do")
    if problems := target.problems():
        raise ConfigError(f"{args.target} can't be used yet:\n  - " + "\n  - ".join(problems))
    return Credentials(auth, target.base_url, target.timeout, set(), str(target.find(target.ca_file)) if target.ca_file else True)


def command_login(args) -> int:
    credentials = person(args)
    credentials.log_in()
    print("Signed in. You won't be asked again until this sign-in runs out.")
    if not credentials._refresh:
        print("This service gave no refresh token, so that will be soon. Asking for the scope offline_access often helps.")
    return PASSED


def command_logout(args) -> int:
    print("Signed out." if person(args).log_out() else "Nobody was signed in.")
    return PASSED


def command_history(args) -> int:
    with History(args.history) as history:
        names = [args.name] if args.name else history.targets()
        if not names:
            print("No runs saved yet.")
        for name in names:
            print(name)
            for p in history.runs(name, args.limit):
                when = p.started[:16].replace("T", " ")
                print(f"  #{p.id:<4} {when}  {p.verdict:<10} {p.pass_rate:5.1f}%  {p.passed} passed, {p.failed} failed, {p.skipped} not tested  {p.label}")
    return PASSED


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="crs-harness", description="Certify an API against its OpenAPI contract.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="make starter files for your own API")
    init.add_argument("folder", nargs="?", default=".")
    init.set_defaults(action=command_init)

    run = commands.add_parser("run", help="run a certification")
    run.add_argument("--target", default=DEFAULT_TARGET, help="target file (default: the bundled API)")
    run.add_argument("--engine", choices=["auto", "newman", "python"], default="auto", help="what runs the booking flow")
    run.add_argument("--only", nargs="+", metavar="AREA", choices=[slug(a) for a in CATEGORIES], help="run some areas only, without saving to history")
    run.add_argument("--label", default="", help="a short note to save with this run, such as a release number")
    run.add_argument("--out", help="folder for the report")
    run.add_argument("--plant", metavar="FILE", help="plant the failures in this file and see whether they are noticed")
    run.add_argument("--defects", help="bundled API only: all, none, or numbers such as 1,4,9")
    run.add_argument("--expect-defects", action="store_true", help="succeed only if exactly the known defects are caught")
    run.add_argument("--fail-on-new", action="store_true", help="succeed unless something that used to pass now fails")
    run.add_argument("--no-history", action="store_true", help="don't save this run")
    run.set_defaults(action=command_run)

    check = commands.add_parser("check", help="check a target file without sending anything")
    check.add_argument("--target", default=DEFAULT_TARGET)
    check.set_defaults(action=command_check)

    for name, action, text in (("login", command_login, "sign in as a person, once"), ("logout", command_logout, "forget a saved sign-in")):
        person = commands.add_parser(name, help=text)
        person.add_argument("--target", required=True)
        person.add_argument("--second", action="store_true", help="the second_partner account")
        person.set_defaults(action=action)

    paper = commands.add_parser("certificate", help="redo the certificate from saved results")
    paper.add_argument("--result", help="saved results (default: the latest under reports/)")
    paper.add_argument("--template", help="your HTML template")
    paper.add_argument("--out", help="where to save it (default: beside the results)")
    paper.set_defaults(action=command_certificate)

    past = commands.add_parser("history", help="list past runs")
    past.add_argument("--name", help="one target only")
    past.add_argument("--limit", type=int, default=20)
    past.set_defaults(action=command_history)

    for command in (run, past):
        command.add_argument("--history", default=DEFAULT_HISTORY, help="where runs are saved")

    args = parser.parse_args(argv)
    try:
        return args.action(args)
    except (ConfigError, ContractError) as error:
        print(error, file=sys.stderr)
        return BAD_SETUP
    except SignInError as error:
        print(f"Couldn't sign in: {error}", file=sys.stderr)
        return UNREACHABLE


if __name__ == "__main__":
    sys.exit(main())
