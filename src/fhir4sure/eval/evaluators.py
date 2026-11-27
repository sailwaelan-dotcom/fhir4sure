"""Deterministic, span-aware evaluation harness (ADR-0005 / ADR-0007).

The harness runs the real runtime proxy on synthetic cases and computes the
six blocking release-gate metrics. PII auditing is provenance-based: a
remaining surface occurrence is only accepted when it is covered by an
audited ``CLINICAL_EPONYM`` decision span. Naive ``value in payload`` checks
are deliberately not used.
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fhir4sure.crypto import (
    KeyRing,
    PseudonymizationSession,
    open_sealed_context,
    rehydrate_text,
)
from fhir4sure.detectors.base import Role
from fhir4sure.fhir_processor import (
    collect_text_values,
    rehydrate_fhir_payload,
    validate_fhir_payload,
)
from fhir4sure.lexicon.loader import EponymLexicon, fold
from fhir4sure.logging_utils import KindOnlyJsonFormatter
from fhir4sure.policy import DEFAULT_POLICY, GatePolicy, PrivacyPolicy
from fhir4sure.proxy import (
    PseudonymizeResult,
    get_default_lexicon,
    pseudonymize,
)

_REVERSE_INFERENCE_RE = re.compile(
    r"(?i)(?:syndrome|maladie|signe|échelle|echelle|score|phototype|test|disease|sign|scale)"
    r"\s+(?:de\s+|d['’]|of\s+)?\[(?:PATIENT|LOCATION)_\d+\]"
)
_AMBIGUOUS_TOKEN_RE = re.compile(r"\[(?:PATIENT|LOCATION|PRACTITIONER|ORGANIZATION)_\d+\]")


@dataclass
class MetricResult:
    name: str
    value: float
    numerator: float
    denominator: float
    threshold: float
    direction: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": round(self.value, 6),
            "numerator": self.numerator,
            "denominator": self.denominator,
            "threshold": self.threshold,
            "direction": self.direction,
            "passed": self.passed,
            "detail": self.detail,
        }


@dataclass
class CaseReport:
    case_id: str
    language: str
    expected_outcome: str
    outcome: str
    expected_block_code: str | None
    block_code: str | None
    fhir_valid: bool | None = None
    pii_leaks: int = 0
    leak_reasons: list[str] = field(default_factory=list)
    eponym_total: int = 0
    eponym_preserved: int = 0
    collision_applicable: bool = False
    collision_ok: bool = True
    clinical_total: int = 0
    clinical_preserved: int = 0
    roundtrip_applicable: bool = False
    roundtrip_ok: bool = True
    expectation_failures: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list, repr=False)
    searchable_text: str = field(default="", repr=False)

    @property
    def passed(self) -> bool:
        return not self.expectation_failures


@dataclass
class GateReport:
    status: str
    policy: PrivacyPolicy
    lexicon: EponymLexicon
    metrics: dict[str, MetricResult]
    cases: list[CaseReport]
    failures: list[dict[str, str]]
    expectation_failures: list[dict[str, str]]
    timestamp_utc: str

    @property
    def case_count(self) -> int:
        return len(self.cases)

    @property
    def passed_cases(self) -> int:
        return sum(1 for case in self.cases if case.passed)

    @property
    def failed_cases(self) -> int:
        return self.case_count - self.passed_cases

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "case_count": self.case_count,
            "passed_cases": self.passed_cases,
            "failed_cases": self.failed_cases,
            "metrics": {name: metric.to_dict() for name, metric in self.metrics.items()},
            "thresholds": self.policy.gate.as_thresholds(),
            "failures": self.failures,
            "expectation_failures": self.expectation_failures,
            "policy_id": self.policy.policy_id,
            "policy_version": self.policy.policy_version,
            "purpose": self.policy.purpose.value,
            "lexicon_version": self.lexicon.version,
            "lexicon_sha256": self.lexicon.sha256,
            "timestamp_utc": self.timestamp_utc,
        }


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@contextlib.contextmanager
def _capture_kind_only_logs() -> Iterator[list[str]]:
    handler = _MemoryLogHandler()
    handler.setFormatter(KindOnlyJsonFormatter())
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    try:
        yield handler.lines
    finally:
        root.removeHandler(handler)
        root.setLevel(previous_level)


def _case_policy(base: PrivacyPolicy, case: dict[str, Any]) -> PrivacyPolicy:
    override = case.get("policy") or {}
    updates: dict[str, Any] = {}
    if "profile" in override:
        updates["profile"] = override["profile"]
    if "purpose" in override:
        updates["purpose"] = override["purpose"]
    if "ambiguity_mode" in override:
        updates["ambiguity_mode"] = override["ambiguity_mode"]
    for key in ("mask_practitioner", "mask_organization", "mask_location"):
        if key in override:
            updates[key] = bool(override[key])
    return PrivacyPolicy(**{**base.model_dump(), **updates}) if updates else base


def _searchable_text(result: PseudonymizeResult) -> str:
    parts: list[str] = []
    if result.payload is not None:
        parts.extend(collect_text_values(result.payload))
    if result.text is not None:
        parts.append(result.text)
    return "\n".join(parts)


def _audit_field(audit: Any) -> list[str]:
    reasons: list[str] = []
    eponym_spans = [
        (decision.out_start, decision.out_end, fold(decision.value))
        for decision in audit.decisions
        if decision.role is Role.CLINICAL_EPONYM
        and decision.out_start is not None
        and decision.out_end is not None
    ]
    for decision in audit.decisions:
        if decision.role is Role.PII and len(decision.value) >= 2:
            for match in re.finditer(re.escape(decision.value), audit.output, re.IGNORECASE):
                covered = any(
                    match.start() >= start
                    and match.end() <= end
                    and fold(decision.value) == eponym_value
                    for start, end, eponym_value in eponym_spans
                )
                if not covered:
                    reasons.append("pii_surface_survives")
                    break
        if decision.role is Role.AMBIGUOUS and decision.out_start is not None:
            segment = audit.output[decision.out_start : decision.out_end or decision.out_start]
            if _AMBIGUOUS_TOKEN_RE.search(segment):
                reasons.append("ambiguous_token_reuse")
    if _REVERSE_INFERENCE_RE.search(audit.output):
        reasons.append("reverse_inference_pattern")
    return reasons


def audit_session(session: PseudonymizationSession) -> list[str]:
    reasons: list[str] = []
    for audit in session.audits:
        reasons.extend(_audit_field(audit))
    return sorted(set(reasons))


def _log_leaks(logs: list[str], must_not_leak: list[str]) -> list[str]:
    reasons: list[str] = []
    for line in logs:
        for value in must_not_leak:
            if len(value) >= 4 and value in line:
                reasons.append("pii_in_logs")
                break
    return sorted(set(reasons))


def _collision_ok(
    collision: dict[str, Any],
    result: PseudonymizeResult,
    search_text: str,
) -> bool:
    kind = collision.get("kind")
    if kind == "clear":
        preserved = collision.get("preserved", [])
        masked = collision.get("masked_surfaces", [])
        if not all(value in search_text for value in preserved):
            return False
        if any(value in search_text for value in masked):
            return False
        return "[REDACTED_AMBIGUOUS]" not in search_text
    if kind == "ambiguous_block":
        return result.outcome == "blocked"
    if kind == "ambiguous_mask":
        if result.outcome != "pseudonymized":
            return False
        if collision.get("require_redacted", True) and "[REDACTED_AMBIGUOUS]" not in search_text:
            return False
        checked_text = result.text if result.text is not None else search_text
        return not any(token in checked_text for token in collision.get("forbidden_tokens", []))
    return False


def _roundtrip_ok(
    spec: dict[str, Any],
    result: PseudonymizeResult,
    input_text: str | None,
    keyring: KeyRing,
) -> bool:
    if result.sealed_context is None:
        return False
    context = open_sealed_context(result.sealed_context, keyring)
    mode = spec.get("mode", "exact_text")
    if mode == "exact_text":
        if result.text is None or input_text is None:
            return False
        restored = rehydrate_text(result.text, context.mapping, context.date_shifts)
        return restored.text == input_text
    if mode == "contains":
        values = spec.get("values", [])
        if result.text is not None:
            restored = rehydrate_text(result.text, context.mapping, context.date_shifts)
            if all(value in restored.text for value in values):
                return True
        if result.payload is not None:
            restored_payload, _, _, _ = rehydrate_fhir_payload(
                result.payload,
                context.mapping,
                context.date_shifts,
                structured_restorations=context.structured_restorations,
            )
            text = "\n".join(collect_text_values(restored_payload))
            return all(value in text for value in values)
    return False


def evaluate_case(
    case: dict[str, Any],
    base_policy: PrivacyPolicy,
    lexicon: EponymLexicon,
    keyring: KeyRing,
) -> CaseReport:
    case_id = str(case.get("id", "unknown"))
    language = str(case.get("language", "fr"))
    input_spec = case.get("input") or {}
    expect = case.get("expect") or {}
    expected_outcome = str(expect.get("outcome", "pseudonymized"))
    expected_block_code = expect.get("block_code")
    policy = _case_policy(base_policy, case)
    metadata = input_spec.get("metadata") if isinstance(input_spec.get("metadata"), dict) else None
    payload = input_spec.get("payload") if isinstance(input_spec.get("payload"), dict) else None
    input_text = input_spec.get("text") if isinstance(input_spec.get("text"), str) else None

    with _capture_kind_only_logs() as logs:
        try:
            result = pseudonymize(
                payload=payload,
                text=input_text,
                metadata=metadata,
                language=language,
                policy=policy,
                lexicon=lexicon,
                keyring=keyring,
                request_id=f"gate-{case_id}",
                seal=True,
            )
        except Exception:  # noqa: BLE001 - gate must report, never crash on a case
            result = PseudonymizeResult(
                request_id=f"gate-{case_id}",
                outcome="error",
                payload=None,
                text=None,
                sealed_context=None,
                manifest={},
            )

    search_text = _searchable_text(result)
    report = CaseReport(
        case_id=case_id,
        language=language,
        expected_outcome=expected_outcome,
        outcome=result.outcome,
        expected_block_code=expected_block_code,
        block_code=result.block_code.value if result.block_code else None,
        logs=list(logs),
        searchable_text=search_text,
    )
    must_not_leak = [str(value) for value in expect.get("must_not_leak", [])]

    if result.outcome != expected_outcome:
        report.expectation_failures.append("outcome_mismatch")
    if expected_block_code and report.block_code != expected_block_code:
        report.expectation_failures.append("block_code_mismatch")

    if result.outcome == "blocked":
        report.pii_leaks = len(_log_leaks(logs, must_not_leak))
        if report.pii_leaks:
            report.leak_reasons = _log_leaks(logs, must_not_leak)
        collision = expect.get("collision")
        if isinstance(collision, dict):
            report.collision_applicable = True
            report.collision_ok = _collision_ok(collision, result, search_text)
            if not report.collision_ok:
                report.expectation_failures.append("collision_failed")
        return report

    if result.outcome == "error":
        report.expectation_failures.append("runtime_error")
        return report

    try:
        validate_fhir_payload(result.payload)
        report.fhir_valid = True
    except Exception:  # noqa: BLE001 - invalid output is a gate failure, not a crash
        report.fhir_valid = False
        report.expectation_failures.append("fhir_invalid")

    leak_reasons = audit_session(result.session) if result.session else []
    leak_reasons.extend(_log_leaks(logs, must_not_leak))
    for value in must_not_leak:
        if value and value in search_text:
            leak_reasons.append("pii_surface_survives")
    report.leak_reasons = sorted(set(leak_reasons))
    report.pii_leaks = len(report.leak_reasons)
    if report.pii_leaks:
        report.expectation_failures.append("pii_leak")

    must_preserve = [str(value) for value in expect.get("must_preserve", [])]
    report.eponym_total = len(must_preserve)
    report.eponym_preserved = sum(1 for value in must_preserve if value in search_text)
    if report.eponym_total and report.eponym_preserved != report.eponym_total:
        report.expectation_failures.append("eponym_missing")

    clinical_invariants = [str(value) for value in expect.get("clinical_invariants", [])]
    report.clinical_total = len(clinical_invariants)
    report.clinical_preserved = sum(1 for value in clinical_invariants if value in search_text)
    if report.clinical_total and report.clinical_preserved != report.clinical_total:
        report.expectation_failures.append("clinical_invariant_missing")

    collision = expect.get("collision")
    if isinstance(collision, dict):
        report.collision_applicable = True
        report.collision_ok = _collision_ok(collision, result, search_text)
        if not report.collision_ok:
            report.expectation_failures.append("collision_failed")

    roundtrip = expect.get("roundtrip")
    if isinstance(roundtrip, dict):
        report.roundtrip_applicable = True
        try:
            report.roundtrip_ok = _roundtrip_ok(roundtrip, result, input_text, keyring)
        except Exception:  # noqa: BLE001 - crypto failure is a gate failure
            report.roundtrip_ok = False
        if not report.roundtrip_ok:
            report.expectation_failures.append("roundtrip_failed")

    for marker in expect.get("must_contain", []):
        if str(marker) not in search_text:
            report.expectation_failures.append("required_marker_missing")
            break
    for marker in expect.get("must_not_contain", []):
        if str(marker) in search_text:
            report.expectation_failures.append("forbidden_marker_present")
            break
    min_date_shifts = expect.get("min_date_shifts")
    if min_date_shifts is not None and result.manifest.get("date_shift_count", 0) < int(
        min_date_shifts
    ):
        report.expectation_failures.append("date_shift_missing")
    return report


def _metric(
    name: str,
    value: float,
    numerator: float,
    denominator: float,
    threshold: float,
    direction: str,
    detail: str,
) -> MetricResult:
    epsilon = 1e-9
    passed = value >= threshold - epsilon if direction == "min" else value <= threshold + epsilon
    return MetricResult(
        name=name,
        value=value,
        numerator=numerator,
        denominator=denominator,
        threshold=threshold,
        direction=direction,
        passed=passed,
        detail=detail,
    )


def _rate(
    name: str,
    numerator: float,
    denominator: float,
    threshold: float,
    direction: str,
) -> MetricResult:
    if denominator <= 0:
        return _metric(name, 1.0, 0, 0, threshold, direction, "no_applicable_cases")
    return _metric(
        name,
        numerator / denominator,
        numerator,
        denominator,
        threshold,
        direction,
        "computed",
    )


def _aggregate(
    reports: list[CaseReport],
    gate: GatePolicy,
) -> dict[str, MetricResult]:
    pseudonymized = [report for report in reports if report.outcome == "pseudonymized"]
    fhir_denominator = len(pseudonymized)
    fhir_numerator = sum(1 for report in pseudonymized if report.fhir_valid)
    pii_denominator = len(reports)
    pii_numerator = sum(1 for report in reports if report.pii_leaks > 0)
    eponym_denominator = sum(report.eponym_total for report in pseudonymized)
    eponym_numerator = sum(report.eponym_preserved for report in pseudonymized)
    collision_cases = [report for report in reports if report.collision_applicable]
    collision_denominator = len(collision_cases)
    collision_numerator = sum(1 for report in collision_cases if report.collision_ok)
    clinical_denominator = sum(report.clinical_total for report in pseudonymized)
    clinical_numerator = sum(report.clinical_preserved for report in pseudonymized)
    roundtrip_cases = [
        report
        for report in pseudonymized
        if report.roundtrip_applicable and report.outcome == "pseudonymized"
    ]
    roundtrip_denominator = len(roundtrip_cases)
    roundtrip_numerator = sum(1 for report in roundtrip_cases if report.roundtrip_ok)
    return {
        "fhir_r4_validity_rate": _rate(
            "fhir_r4_validity_rate",
            fhir_numerator,
            fhir_denominator,
            gate.min_fhir_r4_validity_rate,
            "min",
        ),
        "pii_leak_rate": _rate(
            "pii_leak_rate",
            pii_numerator,
            pii_denominator,
            gate.max_pii_leak_rate,
            "max",
        ),
        "eponym_preservation_rate": _rate(
            "eponym_preservation_rate",
            eponym_numerator,
            eponym_denominator,
            gate.min_eponym_preservation_rate,
            "min",
        ),
        "collision_resolution_accuracy": _rate(
            "collision_resolution_accuracy",
            collision_numerator,
            collision_denominator,
            gate.min_collision_resolution_accuracy,
            "min",
        ),
        "clinical_integrity_rate": _rate(
            "clinical_integrity_rate",
            clinical_numerator,
            clinical_denominator,
            gate.min_clinical_integrity_rate,
            "min",
        ),
        "roundtrip_rehydration_rate": _rate(
            "roundtrip_rehydration_rate",
            roundtrip_numerator,
            roundtrip_denominator,
            gate.min_roundtrip_rehydration_rate,
            "min",
        ),
    }


def evaluate_dataset(
    dataset_path: str | Path,
    policy: PrivacyPolicy | None = None,
    lexicon: EponymLexicon | None = None,
    keyring: KeyRing | None = None,
) -> GateReport:
    policy = policy or DEFAULT_POLICY
    lexicon = lexicon or get_default_lexicon()
    keyring = keyring or KeyRing.from_env(allow_ephemeral=True)
    data = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("dataset must contain a non-empty cases array")

    reports = [evaluate_case(case, policy, lexicon, keyring) for case in cases]
    metrics = _aggregate(reports, policy.gate)
    expectation_failures = [
        {"case_id": report.case_id, "reason": reason}
        for report in reports
        for reason in report.expectation_failures
    ]
    failures = [
        {"metric": name, "reason": "threshold_not_met"}
        for name, metric in metrics.items()
        if not metric.passed
    ]
    status = "PASS" if not failures and not expectation_failures else "BLOCK_DEPLOY"
    return GateReport(
        status=status,
        policy=policy,
        lexicon=lexicon,
        metrics=metrics,
        cases=reports,
        failures=failures,
        expectation_failures=expectation_failures,
        timestamp_utc=datetime.now(UTC).isoformat(timespec="seconds"),
    )
