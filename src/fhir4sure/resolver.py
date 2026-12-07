"""Three-state span arbiter and provenance-preserving renderer (ADR-0005).

``resolve_spans`` classifies every PII/eponym occurrence as ``PII``,
``CLINICAL_EPONYM`` or ``AMBIGUOUS``. ``render_text`` applies the decisions
left-to-right, performs coherent date shifting on non-clinical dates, and
records output offsets so the evaluation harness can audit leaks span-by-span
instead of using naive substring checks.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from fhir4sure.detectors.anchors import AnchorOccurrence
from fhir4sure.detectors.base import (
    DateHit,
    EponymHit,
    Kind,
    ProtectedSpan,
    Role,
    SpanCandidate,
)
from fhir4sure.detectors.structured import shift_date_string
from fhir4sure.errors import BlockCode
from fhir4sure.lexicon.loader import EponymLexicon, fold
from fhir4sure.policy import AmbiguityMode, PrivacyPolicy


@dataclass
class SpanDecision:
    start: int
    end: int
    role: Role
    kind: str
    value: str
    source: str
    confidence: float
    entity_key: str | None = None
    replacement: str | None = None
    out_start: int | None = None
    out_end: int | None = None

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass
class Resolution:
    decisions: list[SpanDecision] = field(default_factory=list)
    blocked_code: BlockCode | None = None
    ambiguous_count: int = 0
    eponym_count: int = 0
    pii_count: int = 0

    @property
    def blocked(self) -> bool:
        return self.blocked_code is not None


@dataclass
class RenderedText:
    output: str
    decisions: list[SpanDecision]
    date_shifts: list[tuple[str, str]]


def _overlaps(start: int, end: int, other_start: int, other_end: int) -> bool:
    return start < other_end and end > other_start


def _overlaps_protected(
    start: int,
    end: int,
    protected: list[ProtectedSpan],
    *,
    numeric_only: bool = False,
) -> bool:
    return any(
        (not numeric_only or span.kind == "clinical_numeric")
        and _overlaps(start, end, span.start, span.end)
        for span in protected
    )


def _should_mask(kind: str, policy: PrivacyPolicy) -> bool:
    if kind == Kind.PRACTITIONER.value:
        return policy.mask_practitioner
    if kind == Kind.ORGANIZATION.value:
        return policy.mask_organization
    if kind == Kind.LOCATION.value:
        return policy.mask_location
    return True


def _is_ner_source(source: str) -> bool:
    return source == "spacy_ner" or source.endswith("_ner") or source.startswith("ner_")


_PERSON_KINDS = frozenset({Kind.PATIENT.value, Kind.PRACTITIONER.value})
_PLACE_ORG_KINDS = frozenset({Kind.ORGANIZATION.value, Kind.LOCATION.value, Kind.ADDRESS.value})


def _is_partial_name_anchor(decision: SpanDecision) -> bool:
    return decision.role is Role.PII and decision.source.endswith((":given", ":family", ":part"))


def _enclosing_pii_compatible(outer: SpanDecision, inner: SpanDecision) -> bool:
    if outer.role is not Role.PII:
        return False
    if outer.kind == inner.kind:
        return True
    if outer.kind in _PERSON_KINDS and inner.kind in _PERSON_KINDS:
        return True
    return inner.source.endswith(":given") and outer.kind in _PLACE_ORG_KINDS


def _priority(decision: SpanDecision) -> int:
    if decision.source.startswith("checksum_") or decision.source in {"email", "iban"}:
        return 100
    if decision.source == "honorific_name" or decision.source.endswith((":full", ":text")):
        return 95
    if decision.source.endswith(":full_comma"):
        return 92
    if decision.source == "patient_label_name":
        return 85
    if decision.role is Role.AMBIGUOUS:
        return 75
    if decision.role is Role.CLINICAL_EPONYM:
        return 70
    if _is_ner_source(decision.source):
        return 50
    return 80


def resolve_spans(
    text: str,
    anchor_occurrences: list[AnchorOccurrence],
    eponym_hits: list[EponymHit],
    structured_candidates: list[SpanCandidate],
    ner_candidates: list[SpanCandidate],
    lexicon: EponymLexicon,
    policy: PrivacyPolicy,
    protected: list[ProtectedSpan] | None = None,
) -> Resolution:
    """Arbitrate all candidates into a non-overlapping, ordered decision set."""

    protected = protected or []
    decisions: list[SpanDecision] = []
    resolved_anchor_ranges: list[tuple[int, int]] = []

    for occurrence in anchor_occurrences:
        if not occurrence.pii_syntax and _overlaps_protected(
            occurrence.start, occurrence.end, protected, numeric_only=True
        ):
            continue
        if not _should_mask(occurrence.kind, policy):
            continue
        overlapping_hits = [
            hit
            for hit in eponym_hits
            if _overlaps(occurrence.start, occurrence.end, hit.start, hit.end)
        ]
        clinical_hits = [hit for hit in overlapping_hits if hit.clinical_context]
        if occurrence.anchor.source.endswith(":full_comma") and any(
            hit.start == occurrence.start and hit.end < occurrence.end for hit in clinical_hits
        ):
            continue
        surface = text[occurrence.start : occurrence.end]
        is_eponym = (
            any(fold(hit.matched_variant) == fold(surface) for hit in overlapping_hits)
            or fold(surface) in lexicon.surface_folded
        )

        if clinical_hits and not occurrence.pii_syntax:
            best = max(clinical_hits, key=lambda hit: hit.confidence)
            decisions.append(
                SpanDecision(
                    start=occurrence.start,
                    end=occurrence.end,
                    role=Role.CLINICAL_EPONYM,
                    kind=best.category,
                    value=surface,
                    source="eponym_context",
                    confidence=best.confidence,
                )
            )
        elif occurrence.pii_syntax or not is_eponym:
            decisions.append(
                SpanDecision(
                    start=occurrence.start,
                    end=occurrence.end,
                    role=Role.PII,
                    kind=occurrence.kind,
                    value=surface,
                    source=occurrence.anchor.source,
                    confidence=1.0 if occurrence.exact else 0.8,
                    entity_key=occurrence.anchor.entity_key,
                )
            )
        else:
            decisions.append(
                SpanDecision(
                    start=occurrence.start,
                    end=occurrence.end,
                    role=Role.AMBIGUOUS,
                    kind=occurrence.kind,
                    value=surface,
                    source="collision_unresolved",
                    confidence=0.5,
                )
            )
        resolved_anchor_ranges.append((occurrence.start, occurrence.end))

    for hit in eponym_hits:
        if not hit.clinical_context:
            continue
        if any(_overlaps(hit.start, hit.end, start, end) for start, end in resolved_anchor_ranges):
            continue
        decisions.append(
            SpanDecision(
                start=hit.start,
                end=hit.end,
                role=Role.CLINICAL_EPONYM,
                kind=hit.category,
                value=text[hit.start : hit.end],
                source="eponym_lexicon",
                confidence=hit.confidence,
            )
        )

    anchor_entity_by_surface: dict[tuple[str, str], str] = {
        (anchor.kind, fold(anchor.value)): anchor.entity_key
        for anchor in {occ.anchor for occ in anchor_occurrences}
        if anchor.entity_key is not None
    }

    for candidate in structured_candidates:
        if not _should_mask(candidate.kind, policy):
            continue
        if candidate.source != "honorific_name" and _overlaps_protected(
            candidate.start, candidate.end, protected, numeric_only=True
        ):
            continue
        if candidate.source != "honorific_name" and any(
            decision.role is Role.CLINICAL_EPONYM
            and _overlaps(candidate.start, candidate.end, decision.start, decision.end)
            for decision in decisions
        ):
            continue
        matched_entity = anchor_entity_by_surface.get((candidate.kind, fold(candidate.value)))
        decisions.append(
            SpanDecision(
                start=candidate.start,
                end=candidate.end,
                role=candidate.role,
                kind=candidate.kind,
                value=candidate.value,
                source=candidate.source,
                confidence=candidate.confidence,
                entity_key=matched_entity,
            )
        )

    for candidate in ner_candidates:
        if not _should_mask(candidate.kind, policy):
            continue
        if _overlaps_protected(candidate.start, candidate.end, protected, numeric_only=True):
            continue
        if candidate.source != "honorific_name" and any(
            decision.role is Role.CLINICAL_EPONYM
            and _overlaps(candidate.start, candidate.end, decision.start, decision.end)
            for decision in decisions
        ):
            continue
        is_bare_eponym = fold(candidate.value) in lexicon.surface_folded
        overlaps_known_pii = any(
            decision.role is Role.PII
            and _overlaps(candidate.start, candidate.end, decision.start, decision.end)
            for decision in decisions
        )
        if is_bare_eponym and not overlaps_known_pii:
            decisions.append(
                SpanDecision(
                    start=candidate.start,
                    end=candidate.end,
                    role=Role.AMBIGUOUS,
                    kind=candidate.kind,
                    value=candidate.value,
                    source="ner_eponym_collision",
                    confidence=0.5,
                )
            )
            continue
        decisions.append(
            SpanDecision(
                start=candidate.start,
                end=candidate.end,
                role=candidate.role,
                kind=candidate.kind,
                value=candidate.value,
                source=candidate.source,
                confidence=candidate.confidence,
            )
        )

    selected = _select_non_overlapping(decisions)
    resolution = Resolution(decisions=selected)
    resolution.ambiguous_count = sum(1 for item in selected if item.role is Role.AMBIGUOUS)
    resolution.eponym_count = sum(1 for item in selected if item.role is Role.CLINICAL_EPONYM)
    resolution.pii_count = sum(1 for item in selected if item.role is Role.PII)
    if resolution.ambiguous_count and policy.ambiguity_mode is AmbiguityMode.BLOCK_CONFLICT:
        resolution.blocked_code = BlockCode.BLOCK_CONFLICT
    return resolution


def _select_non_overlapping(decisions: list[SpanDecision]) -> list[SpanDecision]:
    protected_roles = [d for d in decisions if d.role in {Role.CLINICAL_EPONYM, Role.AMBIGUOUS}]
    filtered: list[SpanDecision] = []
    for inner in decisions:
        if _is_partial_name_anchor(inner) and any(
            outer is not inner
            and _enclosing_pii_compatible(outer, inner)
            and outer.start <= inner.start
            and outer.end >= inner.end
            and outer.length > inner.length
            and not any(_overlaps(outer.start, outer.end, p.start, p.end) for p in protected_roles)
            for outer in decisions
        ):
            continue
        filtered.append(inner)

    ordered = sorted(
        filtered,
        key=lambda item: (-_priority(item), -item.length, item.start),
    )
    selected: list[SpanDecision] = []
    for decision in ordered:
        if any(
            _overlaps(decision.start, decision.end, existing.start, existing.end)
            for existing in selected
        ):
            continue
        selected.append(decision)
    return sorted(selected, key=lambda item: (item.start, item.end))


def render_text(
    text: str,
    resolution: Resolution,
    date_hits: list[DateHit],
    delta_days: int,
    replacement_for: Callable[[SpanDecision], str],
) -> RenderedText:
    """Render pseudonymized text and attach output offsets to each decision."""

    edits: list[tuple[int, int, str, SpanDecision | None]] = []
    for decision in resolution.decisions:
        if decision.role is Role.PII:
            decision.replacement = replacement_for(decision)
            edits.append((decision.start, decision.end, decision.replacement, decision))
        elif decision.role is Role.AMBIGUOUS:
            decision.replacement = "[REDACTED_AMBIGUOUS]"
            edits.append((decision.start, decision.end, decision.replacement, decision))

    date_shifts: list[tuple[str, str]] = []
    for hit in date_hits:
        if any(
            _overlaps(hit.start, hit.end, decision.start, decision.end)
            for decision in resolution.decisions
        ):
            continue
        shifted = shift_date_string(hit.value, delta_days, style=hit.style)
        if shifted is None or shifted == hit.value:
            continue
        edits.append((hit.start, hit.end, shifted, None))
        if hit.style not in {"birth_year_cap", "birth_date_cap"} and not hit.style.startswith(
            "age_bracket:"
        ):
            date_shifts.append((shifted, hit.value))

    edits.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    chunks: list[str] = []
    cursor = 0
    applied: list[tuple[int, int, int, int]] = []
    for start, end, replacement, decision in edits:
        if start < cursor:
            continue
        chunks.append(text[cursor:start])
        out_start = sum(len(chunk) for chunk in chunks)
        chunks.append(replacement)
        out_end = out_start + len(replacement)
        if decision is not None:
            decision.out_start = out_start
            decision.out_end = out_end
        applied.append((start, end, out_start, out_end))
        cursor = end
    chunks.append(text[cursor:])
    output = "".join(chunks)

    for decision in resolution.decisions:
        if decision.out_start is None:
            shift = sum(
                (out_end - out_start) - (end - start)
                for start, end, out_start, out_end in applied
                if end <= decision.start
            )
            decision.out_start = decision.start + shift
            decision.out_end = decision.end + shift

    return RenderedText(output=output, decisions=resolution.decisions, date_shifts=date_shifts)


def contextual_eponym_kind(hit: EponymHit) -> str:
    """Return the kind label used in manifests for an eponym decision."""

    return hit.category if hit.category else Kind.CLINICAL.value
