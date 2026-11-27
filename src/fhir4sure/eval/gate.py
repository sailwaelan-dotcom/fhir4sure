"""Policy-as-Code release gate (ADR-0007).

``PASS`` exits ``0``; any threshold breach or case-expectation failure emits
``BLOCK_DEPLOY`` and exits ``2``. Reports contain only metrics, case IDs and
kind-only failure reasons — never raw PII.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fhir4sure.crypto import KeyRing
from fhir4sure.eval.evaluators import GateReport, evaluate_dataset
from fhir4sure.lexicon.loader import EponymLexicon
from fhir4sure.policy import PrivacyPolicy


def run_gate(
    dataset_path: str | Path,
    *,
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
) -> GateReport:
    return evaluate_dataset(
        dataset_path,
        policy=policy,
        lexicon=lexicon,
        keyring=keyring,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FHIR 4sure Policy-as-Code release gate")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = run_gate(args.dataset)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"{report.status}: {report.passed_cases}/{report.case_count} cases passed")
    return 0 if report.status == "PASS" else 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
