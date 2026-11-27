"""Detection cascade package."""

from __future__ import annotations

from fhir4sure.detectors.anchors import (
    Anchor,
    AnchorOccurrence,
    extract_anchors,
    find_anchor_occurrences,
)
from fhir4sure.detectors.base import (
    DateHit,
    EponymHit,
    Kind,
    ProtectedSpan,
    Role,
    SpanCandidate,
)
from fhir4sure.detectors.eponyms import detect_eponyms, is_eponym_surface
from fhir4sure.detectors.ner import NerDetector, NullNerDetector, SpacyNerDetector
from fhir4sure.detectors.structured import (
    detect_dates,
    detect_protected_spans,
    detect_structured,
    detect_structured_spans,
    shift_date_string,
    validate_iban,
    validate_nhs,
    validate_nir,
    validate_niss,
    validate_ssn,
)

__all__ = [
    "Anchor",
    "AnchorOccurrence",
    "DateHit",
    "EponymHit",
    "Kind",
    "NerDetector",
    "NullNerDetector",
    "ProtectedSpan",
    "Role",
    "SpanCandidate",
    "SpacyNerDetector",
    "detect_dates",
    "detect_eponyms",
    "detect_protected_spans",
    "detect_structured",
    "detect_structured_spans",
    "extract_anchors",
    "find_anchor_occurrences",
    "is_eponym_surface",
    "shift_date_string",
    "validate_iban",
    "validate_nhs",
    "validate_nir",
    "validate_niss",
    "validate_ssn",
]
