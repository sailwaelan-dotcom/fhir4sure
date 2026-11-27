from __future__ import annotations

import pytest
from pydantic import ValidationError

from fhir4sure.policy import (
    DEFAULT_POLICY,
    SAFE_HARBOR_POLICY,
    GatePolicy,
    PolicyProfile,
    PrivacyPolicy,
    ProcessingPurpose,
)


def test_default_policy_is_eu_gdpr_minimization() -> None:
    assert DEFAULT_POLICY.profile is PolicyProfile.EU_GDPR_MINIMIZATION
    assert DEFAULT_POLICY.purpose is ProcessingPurpose.CLINICAL_SUMMARIZATION
    assert DEFAULT_POLICY.omit_fhir_birth_date is True
    assert DEFAULT_POLICY.age_strategy == "eu_brackets"
    assert DEFAULT_POLICY.policy_id == "fhir4sure.eu_gdpr_minimization"
    assert SAFE_HARBOR_POLICY.profile is PolicyProfile.STRICT_SAFE_HARBOR
    assert SAFE_HARBOR_POLICY.omit_fhir_birth_date is False
    assert SAFE_HARBOR_POLICY.age_strategy == "safe_harbor"


def test_core_invariants_cannot_be_disabled() -> None:
    with pytest.raises(ValidationError):
        PrivacyPolicy(enforce_core_invariants=False)


def test_research_ruo_requires_all_quasi_identifiers_masked() -> None:
    with pytest.raises(ValidationError):
        PrivacyPolicy(purpose=ProcessingPurpose.RESEARCH_RUO, mask_organization=False)
    with pytest.raises(ValidationError):
        DEFAULT_POLICY.model_copy(update={"mask_location": False}).with_purpose("research_ruo")


def test_with_profile_and_purpose_return_immutable_copies() -> None:
    us = DEFAULT_POLICY.with_profile("strict_safe_harbor")
    assert us.profile is PolicyProfile.STRICT_SAFE_HARBOR
    assert DEFAULT_POLICY.profile is PolicyProfile.EU_GDPR_MINIMIZATION
    coding = DEFAULT_POLICY.with_purpose("clinical_coding")
    assert coding.purpose is ProcessingPurpose.CLINICAL_CODING
    assert DEFAULT_POLICY.purpose is ProcessingPurpose.CLINICAL_SUMMARIZATION


def test_date_shift_range_is_validated() -> None:
    with pytest.raises(ValidationError):
        PrivacyPolicy(date_shift_min_days=200, date_shift_max_days=100)


def test_age_cap_is_at_least_89() -> None:
    with pytest.raises(ValidationError):
        PrivacyPolicy(max_exposed_age=80)


def test_policy_is_frozen() -> None:
    with pytest.raises(ValidationError):
        DEFAULT_POLICY.policy_version = "other"  # type: ignore[misc]


def test_with_ambiguity_mode_returns_copy() -> None:
    masked = DEFAULT_POLICY.with_ambiguity_mode("MASK_AMBIGUOUS")
    assert masked.ambiguity_mode.value == "MASK_AMBIGUOUS"
    assert DEFAULT_POLICY.ambiguity_mode.value == "BLOCK_CONFLICT"
    assert masked.policy_version == DEFAULT_POLICY.policy_version


def test_gate_thresholds_contract() -> None:
    thresholds = GatePolicy().as_thresholds()
    assert set(thresholds) == {
        "fhir_r4_validity_rate",
        "pii_leak_rate",
        "eponym_preservation_rate",
        "collision_resolution_accuracy",
        "clinical_integrity_rate",
        "roundtrip_rehydration_rate",
    }
    assert thresholds["pii_leak_rate"]["direction"] == "max"
    assert thresholds["pii_leak_rate"]["max"] == 0.0
    assert thresholds["fhir_r4_validity_rate"]["min"] == 1.0
