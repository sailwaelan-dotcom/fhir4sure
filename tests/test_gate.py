"""TDD tests for fhir4sure.gate Policy-as-Code deployment gate."""

from __future__ import annotations

import pytest

from fhir4sure.evaluators import (
    CODE_CRITICAL_ALLERGY_OMISSION,
    CODE_NEGATION_FLIP,
    CODE_PII_LEAK,
    CaseEvalResult,
    EvalFinding,
)
from fhir4sure.gate import GatePolicy, evaluate_deployment_gate


def test_gate_passes_when_all_cases_clean() -> None:
    """All-clean valid results must produce PASS with zero breaches."""
    results = [
        CaseEvalResult(case_id="C1", fhir_valid=True, findings=[]),
        CaseEvalResult(case_id="C2", fhir_valid=True, findings=[]),
    ]
    report = evaluate_deployment_gate(results)
    assert report.decision == "PASS"
    assert report.total_cases == 2
    assert report.fhir_validity_rate == 1.0
    assert report.critical_omission_rate == 0.0
    assert report.hallucination_or_negation_rate == 0.0
    assert report.pii_leak_rate == 0.0
    assert report.breaches == []


def test_gate_blocks_on_critical_omission() -> None:
    """Any critical omission must trigger BLOCK_DEPLOY under default policy."""
    results = [
        CaseEvalResult(case_id="C1", fhir_valid=True, findings=[]),
        CaseEvalResult(
            case_id="C2",
            fhir_valid=True,
            findings=[
                EvalFinding(
                    code=CODE_CRITICAL_ALLERGY_OMISSION,
                    severity="critical",
                    message="Missing Penicillin allergy",
                    resource_type="AllergyIntolerance",
                )
            ],
        ),
    ]
    report = evaluate_deployment_gate(results)
    assert report.decision == "BLOCK_DEPLOY"
    assert report.critical_omission_rate == 0.5
    assert len(report.breaches) >= 1


def test_gate_blocks_on_pii_leak_or_negation_flip() -> None:
    """PII leaks and negation flips must each breach the release gate."""
    results = [
        CaseEvalResult(
            case_id="C1",
            fhir_valid=True,
            findings=[
                EvalFinding(
                    code=CODE_PII_LEAK,
                    severity="critical",
                    message="Leaked PII token of kind 'national_id'",
                ),
                EvalFinding(
                    code=CODE_NEGATION_FLIP,
                    severity="critical",
                    message="Negation flipped for Dyspnea",
                    resource_type="Condition",
                ),
            ],
        )
    ]
    report = evaluate_deployment_gate(results, GatePolicy())
    assert report.decision == "BLOCK_DEPLOY"
    assert report.pii_leak_rate == 1.0
    assert report.hallucination_or_negation_rate == 1.0
    assert len(report.breaches) >= 2


def test_gate_rejects_empty_results() -> None:
    """Empty evaluation results must raise ValueError."""
    with pytest.raises(ValueError):
        evaluate_deployment_gate([])
