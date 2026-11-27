"""Policy-as-Code deployment gate for FHIR 4sure (TDD stub)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from fhir4sure.evaluators import CaseEvalResult


@dataclass(frozen=True)
class GatePolicy:
    """Release-gate thresholds for clinical scribe safety metrics."""

    max_critical_omission_rate: float = 0.0
    max_pii_leak_rate: float = 0.0
    max_hallucination_rate: float = 0.0
    min_fhir_validity_rate: float = 1.0


@dataclass(frozen=True)
class GateReport:
    """Policy-as-Code deployment decision and aggregated rates."""

    decision: Literal["PASS", "BLOCK_DEPLOY"]
    total_cases: int
    fhir_validity_rate: float
    critical_omission_rate: float
    hallucination_or_negation_rate: float
    pii_leak_rate: float
    breaches: list[str] = field(default_factory=list)


def evaluate_deployment_gate(
    results: list[CaseEvalResult],
    policy: GatePolicy | None = None,
) -> GateReport:
    """Aggregate case evaluations and enforce the Policy-as-Code release gate.

    TODO (Souhail):
    1. Reject an empty ``results`` list with ``ValueError("results must not be empty")``.
    2. Default ``policy = policy or GatePolicy()``.
    3. Compute rates over ``total = len(results)``:
       - ``fhir_validity_rate``: fraction with ``r.fhir_valid``
       - ``critical_omission_rate``: fraction with ``r.has_critical_omission``
       - ``hallucination_or_negation_rate``: fraction with ``r.has_hallucination_or_negation_flip``
       - ``pii_leak_rate``: fraction with ``r.has_pii_leak``
    4. Record a clear breach string in ``breaches`` whenever:
       - ``fhir_validity_rate < policy.min_fhir_validity_rate``
       - ``critical_omission_rate > policy.max_critical_omission_rate``
       - ``hallucination_or_negation_rate > policy.max_hallucination_rate``
       - ``pii_leak_rate > policy.max_pii_leak_rate``
    5. Return ``GateReport`` with ``decision="BLOCK_DEPLOY"`` if ``breaches`` is non-empty,
       otherwise ``decision="PASS"``.
    """
    raise NotImplementedError("TODO (Souhail): implement evaluate_deployment_gate")
