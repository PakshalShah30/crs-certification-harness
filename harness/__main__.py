"""Command line.

    python -m harness run                          certify the bundled API
    python -m harness run --target my-partner.yaml certify a partner's API
    python -m harness check --target ...           check a target file, send nothing
    python -m harness history                      list past runs
"""
from __future__ import annotations

import argparse
import os
import sys
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path

from . import report
from .client import SignInError
from .config import ROOT, ConfigError, load_target
from .contract import Contract, ContractError
from .history import History
from .mock_server import DEMO, mock_server
from .run import CATEGORIES, CONCURRENCY, CONTRACT, DATA, FUNCTIONAL, SECURITY, Run, slug
from .suites import booking_flow, concurrency, contract, data, postman, security

PASSED, FAILED, BAD_SETUP, UNREACHABLE = 0, 1, 2, 3
DEFAULT_TARGET = ROOT / "targets" / "bundled-mock.yaml"
DEFAULT_HISTORY = ROOT / "history" / "runs.db"


def choose_engine(wanted: str, target) -> str:
    if wanted == "auto":
        # Newman doesn't retry, so real networks get the Python version.
        steady = target.mock and not target.mock.flaky_every
        return "newman" if steady and postman.find_newman() else "python"
    if wanted == "newman" and not postman.find_newman():
        raise ConfigError("Newman isn't installed. Run `npm install newman`, or use --engine python")
    return wanted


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
    return target, Contract(target.spec_path)


def certify(run: Run, areas: set[str]) -> None:
    flow = postman if run.engine == "newman" else booking_flow
    suites = [(FUNCTIONAL, flow), (DATA, data), (CONCURRENCY, concurrency), (SECURITY, security), (CONTRACT, contract)]
    for area, suite in suites:
        if area in areas:
            run.log(f"\n{area}")
            suite.run(run)
            if area != CONTRACT:
                run.clean_up()
    run.finished = datetime.now(timezone.utc)
    run.checks.sort(key=lambda c: CATEGORIES.index(c.category))


def command_run(args) -> int:
    target, spec = prepare(args)
    areas = {a for a in CATEGORIES if not args.only or slug(a) in args.only}
    with mock_server(target.mock) if target.mock else nullcontext(target.base_url) as address:
        target.base_url = address
        run = Run(target, spec)
        run.engine = choose_engine(args.engine, target)
        print(f"Certifying {target.name} at {address}")
        first = run.client.send("GET", "/health", auth=None)
        if first.status is None:
            print(f"\nCouldn't reach it: {first.error}", file=sys.stderr)
            return UNREACHABLE
        try:
            run.client.main.headers()
        except SignInError as error:
            print(f"\nCouldn't sign in: {error}", file=sys.stderr)
            return UNREACHABLE
        certify(run, areas)

    surprises, missed = run.match_known_defects()
    past, changes = [], None
    if not args.only and not args.no_history:
        with History(args.history) as history:
            run_id = history.save(run, args.label)
            past, changes = history.runs(target.name), history.changes(target.name, run_id)
    folder = Path(args.out) if args.out else ROOT / "reports" / ("" if target.mock else target.slug)
    page = report.write(run, folder, past, changes, surprises)

    print(f"\n{run.verdict}. {report.headline(run, surprises)}")
    if changes:
        print(f"Since the last run: {len(changes.new)} new, {len(changes.fixed)} fixed, {len(changes.still)} still failing.")
    if run.left_behind:
        print(f"Couldn't cancel these test bookings: {', '.join(run.left_behind)}")
    print(f"Report: {page}")

    if args.expect_defects:
        for check in surprises:
            print(f"Unexpected failure: {check.name}", file=sys.stderr)
        for defect in missed:
            print(f"Known defect not caught: {defect}", file=sys.stderr)
        return FAILED if surprises or missed else PASSED
    if args.fail_on_new and changes:
        return FAILED if changes.new else PASSED
    return PASSED if run.verdict == "PASS" else FAILED


def command_check(args) -> int:
    target, spec = prepare(args)
    print(f"{target.name}: ready. {len(spec.operations)} endpoints in contract version {spec.version}.")
    limits = [
        (not target.allow_writes, "allow_writes is off, so nothing that makes a booking will run"),
        (not target.allow_load, "allow_load is off, so simultaneous bookings and rate limits won't be tested"),
        (target.last_room is None, "no last_room, so double-booking won't be tested"),
        (target.auth.type == "none", "no sign-in, so most security checks won't run"),
        (target.auth.type != "none" and target.second_partner is None, "no second_partner, so separation between partners won't be tested"),
        (target.rate_limit is None, "no rate_limit, so rate limiting won't be tested"),
    ]
    for applies, text in limits:
        if applies:
            print(f"  - {text}")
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
    parser = argparse.ArgumentParser(prog="python -m harness", description="Certify a CRS API against its contract.")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="run a certification")
    run.add_argument("--target", default=DEFAULT_TARGET, help="target file (default: the bundled API)")
    run.add_argument("--engine", choices=["auto", "newman", "python"], default="auto", help="what runs the booking flow")
    run.add_argument("--only", nargs="+", metavar="AREA", choices=[slug(a) for a in CATEGORIES], help="run some areas only, without saving to history")
    run.add_argument("--label", default="", help="a short note to save with this run, such as a release number")
    run.add_argument("--out", help="folder for the report")
    run.add_argument("--defects", help="bundled API only: all, none, or numbers such as 1,4,9")
    run.add_argument("--expect-defects", action="store_true", help="succeed only if exactly the known defects are caught")
    run.add_argument("--fail-on-new", action="store_true", help="succeed unless something that used to pass now fails")
    run.add_argument("--no-history", action="store_true", help="don't save this run")
    run.set_defaults(action=command_run)

    check = commands.add_parser("check", help="check a target file without sending anything")
    check.add_argument("--target", default=DEFAULT_TARGET)
    check.set_defaults(action=command_check)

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


if __name__ == "__main__":
    sys.exit(main())
