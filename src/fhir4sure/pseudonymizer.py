"""Per-request text pseudonymization pipeline.

This module wires the four detection layers, the three-state resolver and the
renderer together. It owns no storage: all mappings live in the
:class:`~fhir4sure.crypto.PseudonymizationSession` passed by the caller.
"""

from __future__ import annotations

from dataclasses import dataclass

from fhir4sure.crypto import PseudonymizationSession
from fhir4sure.detectors.anchors import Anchor, find_anchor_occurrences
from fhir4sure.detectors.base import Kind, Role
from fhir4sure.detectors.eponyms import detect_eponyms
from fhir4sure.detectors.ner import NerDetector, NullNerDetector
from fhir4sure.detectors.structured import (
    detect_dates,
    detect_protected_spans,
    detect_structured_spans,
)
from fhir4sure.errors import BlockCode
from fhir4sure.lexicon.loader import EponymLexicon
from fhir4sure.policy import PrivacyPolicy
from fhir4sure.resolver import SpanDecision, render_text, resolve_spans


@dataclass
class TextResult:
    output: str
    decisions: list[SpanDecision]
    blocked_code: BlockCode | None = None


class Pseudonymizer:
    def __init__(
        self,
        session: PseudonymizationSession,
        lexicon: EponymLexicon,
        policy: PrivacyPolicy,
        anchors: list[Anchor],
        ner: NerDetector | None = None,
    ) -> None:
        self.session = session
        self.lexicon = lexicon
        self.policy = policy
        self.anchors = anchors
        self.ner = ner or NullNerDetector()

    def pseudonymize(self, text: str, language: str = "fr", path: str = "text") -> TextResult:
        if not text:
            return TextResult(output=text, decisions=[])
        protected = detect_protected_spans(text)
        anchor_occurrences = find_anchor_occurrences(text, self.anchors)
        eponym_hits = detect_eponyms(text, self.lexicon, language)
        structured_candidates = detect_structured_spans(
            text,
            protected,
            language=language,
            age_strategy=self.policy.age_strategy,
        )
        ner_candidates = self.ner.detect(text, language)
        resolution = resolve_spans(
            text=text,
            anchor_occurrences=anchor_occurrences,
            eponym_hits=eponym_hits,
            structured_candidates=structured_candidates,
            ner_candidates=ner_candidates,
            lexicon=self.lexicon,
            policy=self.policy,
            protected=protected,
        )
        if resolution.blocked_code is not None:
            self.session.add_field_audit(path, text, "", resolution.decisions)
            return TextResult(
                output="",
                decisions=resolution.decisions,
                blocked_code=resolution.blocked_code,
            )
        date_hits = detect_dates(
            text,
            protected,
            language=language,
            max_exposed_age=self.policy.max_exposed_age,
            age_strategy=self.policy.age_strategy,
        )
        rendered = render_text(
            text=text,
            resolution=resolution,
            date_hits=date_hits,
            delta_days=self.session.delta_days,
            replacement_for=self._replacement_for,
        )
        self.session.date_shifts.extend(rendered.date_shifts)
        self.session.add_field_audit(path, text, rendered.output, rendered.decisions)
        return TextResult(output=rendered.output, decisions=rendered.decisions)

    def _replacement_for(self, decision: SpanDecision) -> str:
        kind = decision.kind if decision.kind in _TOKEN_KINDS else Kind.PATIENT.value
        return self.session.token_for(kind, decision.value, entity_key=decision.entity_key)


_TOKEN_KINDS = {
    Kind.PATIENT.value,
    Kind.PRACTITIONER.value,
    Kind.ORGANIZATION.value,
    Kind.LOCATION.value,
    Kind.ADDRESS.value,
    Kind.NATIONAL_ID.value,
    Kind.PHONE.value,
    Kind.EMAIL.value,
    Kind.IBAN.value,
}


def is_pii_decision(decision: SpanDecision) -> bool:
    return decision.role is Role.PII
