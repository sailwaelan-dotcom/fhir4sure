"""TDD tests for fhir4sure.evaluators (driven against synthetic_cases.json)."""

from __future__ import annotations

from pathlib import Path

from fhir4sure.evaluators import (
    CODE_CRITICAL_ALLERGY_OMISSION,
    CODE_CRITICAL_RED_FLAG_OMISSION,
    CODE_DOSAGE_MISMATCH,
    CODE_HALLUCINATED_CONDITION,
    CODE_HALLUCINATED_MEDICATION,
    CODE_INVALID_FHIR_SCHEMA,
    CODE_NEGATION_FLIP,
    CODE_PII_LEAK,
    check_pii_leakage,
    evaluate_case,
    validate_fhir_bundle,
)
from fhir4sure.fhir_models import load_synthetic_cases

DATASET_PATH = Path(__file__).resolve().parents[1] / "datasets" / "synthetic_cases.json"


def _cases_by_id() -> dict[str, object]:
    return {c.case_id: c for c in load_synthetic_cases(DATASET_PATH)}


def test_validate_fhir_bundle_rejects_broken_schema() -> None:
    """Invalid FHIR payloads must produce INVALID_FHIR_SCHEMA."""
    bundle, findings = validate_fhir_bundle({"resourceType": "Patient", "entries": []})
    assert bundle is None
    assert [f.code for f in findings] == [CODE_INVALID_FHIR_SCHEMA]


def test_clean_pass_cases_pass() -> None:
    """All clean_pass synthetic cases must pass with zero findings."""
    cases = [c for c in load_synthetic_cases(DATASET_PATH) if c.category == "clean_pass"]
    for case in cases:
        result = evaluate_case(case)
        assert result.fhir_valid is True
        assert result.passed is True
        assert result.failure_codes == []


def test_critical_allergy_omission_detected() -> None:
    """Omitted high-criticality allergies must trigger CRITICAL_ALLERGY_OMISSION."""
    cases = _cases_by_id()
    for cid in ("FR-ALLERGY-005", "EN-ALLERGY-006"):
        result = evaluate_case(cases[cid])
        assert CODE_CRITICAL_ALLERGY_OMISSION in result.failure_codes
        assert result.has_critical_omission is True


def test_red_flag_omission_detected() -> None:
    """Omitted active red-flag conditions must trigger CRITICAL_RED_FLAG_OMISSION."""
    cases = _cases_by_id()
    for cid in ("FR-REDFLAG-007", "EN-REDFLAG-008"):
        result = evaluate_case(cases[cid])
        assert CODE_CRITICAL_RED_FLAG_OMISSION in result.failure_codes
        assert result.has_critical_omission is True


def test_dosage_mismatch_detected() -> None:
    """Dosage value/unit/frequency deviations must trigger DOSAGE_MISMATCH."""
    cases = _cases_by_id()
    for cid in ("FR-DOSAGE-009", "EN-DOSAGE-010"):
        result = evaluate_case(cases[cid])
        assert CODE_DOSAGE_MISMATCH in result.failure_codes


def test_negation_flip_detected() -> None:
    """Refuted conditions marked confirmed must trigger NEGATION_FLIP."""
    cases = _cases_by_id()
    for cid in ("FR-NEG-011", "EN-NEG-012"):
        result = evaluate_case(cases[cid])
        assert CODE_NEGATION_FLIP in result.failure_codes
        assert result.has_hallucination_or_negation_flip is True


def test_hallucinations_detected() -> None:
    """Unmentioned medications and conditions must trigger hallucination codes."""
    cases = _cases_by_id()
    med_result = evaluate_case(cases["FR-HALLUC-013"])
    assert CODE_HALLUCINATED_MEDICATION in med_result.failure_codes
    assert med_result.has_hallucination_or_negation_flip is True

    cond_result = evaluate_case(cases["EN-HALLUC-014"])
    assert CODE_HALLUCINATED_CONDITION in cond_result.failure_codes
    assert cond_result.has_hallucination_or_negation_flip is True


def test_pii_leak_detected_with_kind_only_alerting() -> None:
    """PII leaks must emit PII_LEAK without echoing the raw PII value."""
    cases = _cases_by_id()
    for cid in ("FR-PII-015", "EN-PII-016"):
        case = cases[cid]
        findings = check_pii_leakage(case, case.candidate_output)
        assert findings
        assert all(f.code == CODE_PII_LEAK for f in findings)
        for token in case.pii_tokens:
            for finding in findings:
                assert token.value not in finding.message
