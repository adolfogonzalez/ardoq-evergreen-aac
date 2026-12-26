"""The offline architecture review (ADR 0071), as one command::

    python tests/offline_review.py

It needs no network and no credentials. It reads the example architecture of
the Payments Platform and a small invented estate that matches it, runs the
sync once against the Ardoq stand-in, builds the curated model on DuckDB, and
prints the four review questions with the status of every expected fact:
answered, partly answered or missing, and the known gaps by name.

It exits 0 when every fact has the status ``data/review_expected.json`` gives
it and 1 when one does not: an answered fact was lost, or a known gap has
closed and its line still lists it. ``--expected`` prints the expected facts
and runs nothing.

``--publish-target none`` runs the same review for a deployment that publishes
to no Ardoq environment (ADR 0072): the answers are the same, and the notice
says that Ardoq was not updated in place of naming the stand-in.

This is a test and a developer's tool. It is not a production path, and it
proves nothing of Ardoq: the answers come from the curated data alone.
"""

import argparse
import logging
import sys
from typing import List, Optional, Sequence, Tuple

from _review_answers import (
    Curated,
    Expected,
    Finding,
    application_problems,
    evaluate,
    load_expected,
    problems,
    report,
)
from _review_run import ReviewRun, run_review

from ardoq_sync.publish_target import TARGET_ARDOQ, TARGETS


def review(run: ReviewRun, expected: Optional[Expected] = None) -> Tuple[str, List[str]]:
    """The printed review of ``run`` and the points on which the data and the
    expected file disagree. A source the run could not read or push is one."""
    held = expected or load_expected()
    curated = Curated.of(run)
    findings: List[Finding] = evaluate(held, curated)
    found = [f"The run did not finish {source}." for source in run.failed]
    found += application_problems(held, curated) + problems(findings)
    return report(held, findings, found, run.notice), found


def expected_facts(expected: Expected) -> str:
    """The expected facts by question, with what each is today."""
    lines: List[str] = []
    for number, (identifier, question) in enumerate(expected.questions, 1):
        lines.append(f"{number}. {question}")
        lines += [
            f"   {fact.id} [{fact.today}]: {fact.text}"
            for fact in expected.facts
            if fact.question == identifier
        ]
    return "\n".join(lines) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Answer the four architecture review questions for the reference "
        "application from the curated data, offline."
    )
    parser.add_argument(
        "--expected", action="store_true", help="print the expected facts and run nothing"
    )
    parser.add_argument(
        "--verbose", action="store_true", help="show the warnings the engine logs during the run"
    )
    parser.add_argument(
        "--publish-target",
        choices=TARGETS,
        default=TARGET_ARDOQ,
        help="where the run publishes: the Ardoq stand-in, or nowhere (ADR 0072)",
    )
    args = parser.parse_args(argv)
    if args.expected:
        sys.stdout.write(expected_facts(load_expected()))
        return 0
    # The engine warns of what an unconfigured deployment lacks; the review is
    # the output here.
    logging.disable(logging.NOTSET if args.verbose else logging.CRITICAL)
    try:
        text, found = review(run_review(publish_target=args.publish_target))
    finally:
        logging.disable(logging.NOTSET)
    sys.stdout.write(text)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
