"""Privacy policy profiles and release-gate thresholds.

The policy is deliberately small and immutable: the non-relaxable core
(direct identifiers, hidden FHIR vectors, clinical integrity guard, kind-only
logging) is encoded in :class:`PrivacyPolicy` via ``enforce_core_invariants``
and cannot be disabled by callers. Only the profile, purpose, quasi-identifier
tier, and ambiguous-collision mode are exposed as versioned policy knobs, as
required by ADR-0006 and ADR-0008.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AmbiguityMode(StrEnum):
    """Behaviour when a PII / eponym collision cannot be resolved."""

    BLOCK_CONFLICT = "BLOCK_CONFLICT"
    MASK_AMBIGUOUS = "MASK_AMBIGUOUS"


class PolicyProfile(StrEnum):
    """Named privacy policy profile (ADR-0006 / ADR-0008)."""

    EU_GDPR_MINIMIZATION = "eu_gdpr_minimization"
    STRICT_SAFE_HARBOR = "strict_safe_harbor"


class ProcessingPurpose(StrEnum):
    """Declared processing purpose for GDPR Art. 5.1.b/c & Art. 30."""

    CLINICAL_SUMMARIZATION = "clinical_summarization"
    CLINICAL_CODING = "clinical_coding"
    RESEARCH_RUO = "research_ruo"


class GatePolicy(BaseModel):
    """Non-negotiable thresholds for the six release-gate metrics (ADR-0007)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    min_fhir_r4_validity_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    max_pii_leak_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    min_eponym_preservation_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    min_collision_resolution_accuracy: float = Field(default=1.0, ge=0.0, le=1.0)
    min_clinical_integrity_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    min_roundtrip_rehydration_rate: float = Field(default=1.0, ge=0.0, le=1.0)

    def as_thresholds(self) -> dict[str, dict[str, float | str]]:
        """Return a JSON-friendly threshold description for gate reports."""

        return {
            "fhir_r4_validity_rate": {"min": self.min_fhir_r4_validity_rate, "direction": "min"},
            "pii_leak_rate": {"max": self.max_pii_leak_rate, "direction": "max"},
            "eponym_preservation_rate": {
                "min": self.min_eponym_preservation_rate,
                "direction": "min",
            },
            "collision_resolution_accuracy": {
                "min": self.min_collision_resolution_accuracy,
                "direction": "min",
            },
            "clinical_integrity_rate": {
                "min": self.min_clinical_integrity_rate,
                "direction": "min",
            },
            "roundtrip_rehydration_rate": {
                "min": self.min_roundtrip_rehydration_rate,
                "direction": "min",
            },
        }


class PrivacyPolicy(BaseModel):
    """Versioned privacy policy.

    ``enforce_core_invariants`` is a ``Literal[True]`` on purpose: the core
    masking guarantees (direct identifiers, hidden FHIR vectors, clinical guard,
    kind-only logging) are not policy-adjustable. ``profile`` selects between
    the EU GDPR data minimization default (``eu_gdpr_minimization``, ADR-0008)
    and the US Safe Harbor compatibility profile (``strict_safe_harbor``,
    ADR-0006).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile: PolicyProfile = PolicyProfile.EU_GDPR_MINIMIZATION
    purpose: ProcessingPurpose = ProcessingPurpose.CLINICAL_SUMMARIZATION
    enforce_core_invariants: Literal[True] = True
    ambiguity_mode: AmbiguityMode = AmbiguityMode.BLOCK_CONFLICT
    mask_practitioner: bool = True
    mask_organization: bool = True
    mask_location: bool = True
    max_exposed_age: int = Field(default=89, ge=89, le=120)
    date_shift_min_days: int = Field(default=30, ge=1, le=365)
    date_shift_max_days: int = Field(default=180, ge=1, le=365)
    sealed_context_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    policy_version: str = "2026.11.2"
    gate: GatePolicy = Field(default_factory=GatePolicy)

    @model_validator(mode="after")
    def _validate_shift_range(self) -> PrivacyPolicy:
        if self.date_shift_min_days > self.date_shift_max_days:
            raise ValueError("date_shift_min_days must be <= date_shift_max_days")
        return self

    @model_validator(mode="after")
    def _validate_purpose_constraints(self) -> PrivacyPolicy:
        if self.purpose is ProcessingPurpose.RESEARCH_RUO and not (
            self.mask_practitioner and self.mask_organization and self.mask_location
        ):
            raise ValueError("research_ruo purpose requires masking all quasi-identifiers")
        return self

    def with_ambiguity_mode(self, mode: AmbiguityMode | str) -> PrivacyPolicy:
        """Return a copy of this policy with a different ambiguity mode."""

        return self.model_copy(update={"ambiguity_mode": AmbiguityMode(mode)})

    def with_profile(self, profile: PolicyProfile | str) -> PrivacyPolicy:
        """Return a copy of this policy with a different profile."""

        return self.model_copy(update={"profile": PolicyProfile(profile)})

    def with_purpose(self, purpose: ProcessingPurpose | str) -> PrivacyPolicy:
        """Return a re-validated copy of this policy with a different purpose."""

        return PrivacyPolicy(**{**self.model_dump(), "purpose": ProcessingPurpose(purpose)})

    @property
    def omit_fhir_birth_date(self) -> bool:
        return self.profile is PolicyProfile.EU_GDPR_MINIMIZATION

    @property
    def age_strategy(self) -> Literal["eu_brackets", "safe_harbor"]:
        return (
            "eu_brackets" if self.profile is PolicyProfile.EU_GDPR_MINIMIZATION else "safe_harbor"
        )

    @property
    def policy_id(self) -> str:
        return f"fhir4sure.{self.profile.value}"


DEFAULT_POLICY = PrivacyPolicy()
SAFE_HARBOR_POLICY = PrivacyPolicy(profile=PolicyProfile.STRICT_SAFE_HARBOR)
