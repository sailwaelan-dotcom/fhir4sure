"""Layer 4: pluggable local NER boundary (ADR-0004).

``NullNerDetector`` is the deterministic CI default. ``SpacyNerDetector`` is
the production adapter shipped in the optional ``.[ner]`` extra. Both return
kind-only span candidates; the resolver decides whether a candidate collides
with a preserved clinical eponym.
"""

from __future__ import annotations

from typing import Protocol

from fhir4sure.detectors.base import Kind, Role, SpanCandidate


class NerDetector(Protocol):
    name: str

    def detect(self, text: str, language: str) -> list[SpanCandidate]: ...


class NullNerDetector:
    """No-op detector: zero ML dependencies, 100% deterministic in CI."""

    name = "null"

    def detect(self, text: str, language: str) -> list[SpanCandidate]:
        return []


class SpacyNerDetector:
    """Local spaCy NER adapter.

    Only person/organisation/location entities are mapped to PII candidates.
    The model stays entirely local; no text ever leaves the process before
    pseudonymization completes. Requires the optional ``.[ner]`` extra.
    """

    name = "spacy"

    def __init__(self, model: str = "fr_core_news_sm", model_en: str | None = None) -> None:
        try:
            import spacy
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise RuntimeError("SpacyNerDetector requires the optional '.[ner]' extra") from exc
        self._spacy = spacy
        self._models = {language: model for language in ("fr", "en")}
        if model_en:
            self._models["en"] = model_en
        self._loaded: dict[str, object] = {}

    def _pipeline(self, language: str) -> object:
        key = "en" if language == "en" else "fr"
        if key not in self._loaded:
            self._loaded[key] = self._spacy.load(
                self._models[key], disable=["parser", "lemmatizer"]
            )
        return self._loaded[key]

    def detect(self, text: str, language: str) -> list[SpanCandidate]:
        if not text:
            return []
        document = self._pipeline(language)(text)  # type: ignore[operator]
        mapping = {
            "PER": Kind.PATIENT.value,
            "PERSON": Kind.PATIENT.value,
            "ORG": Kind.ORGANIZATION.value,
            "LOC": Kind.LOCATION.value,
            "GPE": Kind.LOCATION.value,
        }
        candidates: list[SpanCandidate] = []
        for entity in document.ents:
            kind = mapping.get(entity.label_)
            if kind is None:
                continue
            candidates.append(
                SpanCandidate(
                    start=entity.start_char,
                    end=entity.end_char,
                    role=Role.PII,
                    kind=kind,
                    value=entity.text,
                    source="spacy_ner",
                    confidence=0.7,
                )
            )
        return candidates


__all__ = ["NerDetector", "NullNerDetector", "SpacyNerDetector"]
