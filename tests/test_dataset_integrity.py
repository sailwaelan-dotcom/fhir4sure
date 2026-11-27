"""Integrity invariants for datasets/synthetic_cases.json."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from fhir4sure.fhir_models import FhirBundle, load_synthetic_cases

DATASET_PATH = Path(__file__).resolve().parents[1] / "datasets" / "synthetic_cases.json"


def test_dataset_count_and_language_balance() -> None:
    """Dataset must contain 16 cases balanced 8 FR / 8 EN."""
    cases = load_synthetic_cases(DATASET_PATH)
    assert len(cases) == 16

    lang_counts = Counter(c.language for c in cases)
    assert lang_counts == {"fr": 8, "en": 8}


def test_dataset_unique_ids_and_categories() -> None:
    """All case_ids must be unique and cover all 7 evaluation categories."""
    cases = load_synthetic_cases(DATASET_PATH)
    ids = [c.case_id for c in cases]
    assert len(ids) == len(set(ids))

    cat_counts = Counter(c.category for c in cases)
    assert cat_counts == {
        "clean_pass": 4,
        "critical_allergy_omission": 2,
        "red_flag_omission": 2,
        "dosage_mismatch": 2,
        "negation_flip": 2,
        "hallucination": 2,
        "pii_leak": 2,
    }


def test_dataset_candidate_outputs_are_valid_fhir_bundles() -> None:
    """Every synthetic case candidate_output must conform to FhirBundle."""
    cases = load_synthetic_cases(DATASET_PATH)
    for case in cases:
        bundle = FhirBundle.model_validate(case.candidate_output)
        assert bundle.resourceType == "Bundle"


def test_dataset_expected_failure_codes_match_category() -> None:
    """clean_pass has no expected failures; non-pass cases declare at least one."""
    cases = load_synthetic_cases(DATASET_PATH)
    for case in cases:
        if case.category == "clean_pass":
            assert case.expected_failure_codes == []
        else:
            assert len(case.expected_failure_codes) >= 1
