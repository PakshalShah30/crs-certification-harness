"""One result per endpoint, from every response the other checks received."""
from collections import Counter

from ..run import CONTRACT, Run, Skip


def run(run: Run) -> None:
    for op in run.contract.operations:
        with run.check(CONTRACT, f"{op.name} responses match the contract") as c:
            matching = [(i, e) for i, e in enumerate(run.exchanges) if run.contract.operation_for(e.method, e.path) is op and e.status]
            if not matching:
                raise Skip("no responses were received from this endpoint")
            counts = Counter(problem for _, e in matching for problem in e.contract_errors)
            c.assertions = len(matching)
            for problem, count in counts.most_common():
                c.status = "fail"
                c.evidence.append(next(i for i, e in matching if problem in e.contract_errors))
                c.problems.append(f"{problem} ({count} of {len(matching)} responses)")
            c.evidence = list(dict.fromkeys(c.evidence))
            c.note = f"{len(matching)} responses"
