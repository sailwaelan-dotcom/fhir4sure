from __future__ import annotations

import pytest
from pydantic import ValidationError

from fhir4sure.policy import DEFAULT_POLICY, GatePolicy, PrivacyPolicy


def test_strict_safe_harbor_cannot_be_disabled() -> None:
    with pytest.raises(ValidationError):
        PrivacyPolicy(strict_safe_harbor=False)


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
