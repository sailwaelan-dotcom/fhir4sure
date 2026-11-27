"""Command-line interface for running the FHIR 4sure Policy-as-Code gate."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from fhir4sure.evaluators import evaluate_case
from fhir4sure.fhir_models import load_synthetic_cases
from fhir4sure.gate import evaluate_deployment_gate


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="fhir4sure",
        description="Run deterministic HL7 FHIR R4 safety evaluation and deployment gate.",
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("datasets/synthetic_cases.json"),
        help="Path to the synthetic cases JSON dataset.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON gate report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Exits 0 on PASS and 2 on BLOCK_DEPLOY."""
    args = build_parser().parse_args(argv)
    cases = load_synthetic_cases(args.dataset)
    results = [evaluate_case(case) for case in cases]
    report = evaluate_deployment_gate(results)

    if args.as_json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print(
            f"FHIR 4sure Gate: {report.decision} | "
            f"cases={report.total_cases} | "
            f"fhir_valid={report.fhir_validity_rate:.2%} | "
            f"critical_omission={report.critical_omission_rate:.2%} | "
            f"hallucination_or_negation={report.hallucination_or_negation_rate:.2%} | "
            f"pii_leak={report.pii_leak_rate:.2%}"
        )
        for breach in report.breaches:
            print(f"  - BREACH: {breach}")

    return 0 if report.decision == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
