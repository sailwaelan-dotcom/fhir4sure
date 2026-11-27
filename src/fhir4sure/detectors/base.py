"""Shared detector data structures."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    """Three-state span arbitration outcome (ADR-0005)."""

    PII = "PII"
    CLINICAL_EPONYM = "CLINICAL_EPONYM"
    AMBIGUOUS = "AMBIGUOUS"


class Kind(StrEnum):
    """Placeholder families and internal span kinds."""

    PATIENT = "PATIENT"
    PRACTITIONER = "PRACTITIONER"
    ORGANIZATION = "ORGANIZATION"
    LOCATION = "LOCATION"
    ADDRESS = "ADDRESS"
    NATIONAL_ID = "NATIONAL_ID"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    IBAN = "IBAN"
    DATE = "DATE"
    CLINICAL = "CLINICAL"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True)
class SpanCandidate:
    """A candidate PII span emitted by a deterministic detector or NER."""

    start: int
    end: int
    role: Role
    kind: str
    value: str
    source: str
    confidence: float = 1.0


@dataclass(frozen=True)
class ProtectedSpan:
    """A clinical span that must never be altered by numeric/date detectors."""

    start: int
    end: int
    kind: str
    surface: str


@dataclass(frozen=True)
class EponymHit:
    """An eponym occurrence with contextual disambiguation metadata."""

    start: int
    end: int
    canonical: str
    category: str
    ambiguity_risk: str
    matched_variant: str
    clinical_context: bool
    confidence: float
    source: str = "eponym_lexicon"


@dataclass(frozen=True)
class DateHit:
    """A date occurrence eligible for coherent shifting."""

    start: int
    end: int
    value: str
    style: str
