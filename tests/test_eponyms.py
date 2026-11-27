from __future__ import annotations

import pytest

from fhir4sure.detectors.eponyms import detect_eponyms, is_eponym_surface
from fhir4sure.lexicon.loader import fold


def _clinical(text: str, lexicon, language: str = "fr") -> dict[str, bool]:
    return {
        hit.matched_variant: hit.clinical_context for hit in detect_eponyms(text, lexicon, language)
    }


@pytest.mark.parametrize(
    ("text", "language", "surface"),
    [
        ("syndrome de Cushing", "fr", "Cushing"),
        ("maladie de Gilbert", "fr", "Gilbert"),
        ("maladie de Berger", "fr", "Berger"),
        ("échelle de Bristol type 4", "fr", "Bristol"),
        ("phototype de Fitzpatrick III", "fr", "Fitzpatrick"),
        ("score de Glasgow 14", "fr", "Glasgow"),
        ("signe de Murphy", "fr", "Murphy"),
        ("Syndrome de Takutsubo", "fr", "Takutsubo"),
        ("signe de Lasegue", "fr", "Lasegue"),
        ("maladie d'Alzeimer", "fr", "Alzeimer"),
        ("Claude Bernard-Horner", "fr", "Claude Bernard-Horner"),
        ("Grey Turner sign", "fr", "Grey Turner"),
    ],
)
def test_clinical_context_is_detected(text: str, language: str, surface: str, lexicon) -> None:
    hits = detect_eponyms(text, lexicon, language)
    matched = [hit for hit in hits if fold(hit.matched_variant) == fold(surface)]
    assert matched
    assert matched[0].clinical_context


@pytest.mark.parametrize(
    ("text", "surface"),
    [
        ("Cushing stable à 3 mois", "Cushing"),
        ("Gilbert stable", "Gilbert"),
        ("Suivi Bristol", "Bristol"),
    ],
)
def test_context_poor_occurrences_are_not_clinical(text: str, surface: str, lexicon) -> None:
    hits = detect_eponyms(text, lexicon, "fr")
    matched = [hit for hit in hits if fold(hit.matched_variant) == fold(surface)]
    assert matched
    assert not matched[0].clinical_context


@pytest.mark.parametrize(
    ("text", "surface"),
    [
        ("Cushing's syndrome", "Cushing"),
        ("Wilson's disease", "Wilson"),
        ("Murphy's sign", "Murphy"),
        ("Bristol stool scale", "Bristol"),
        ("Fitzpatrick phototype", "Fitzpatrick"),
    ],
)
def test_english_possessive_and_lookahead(text: str, surface: str, lexicon) -> None:
    hits = detect_eponyms(text, lexicon, "en")
    matched = [hit for hit in hits if fold(hit.matched_variant) == fold(surface)]
    assert matched
    assert matched[0].clinical_context


def test_typed_arguments(lexicon) -> None:
    assert _clinical("Bristol 4", lexicon)["Bristol"]
    assert _clinical("Fitzpatrick III", lexicon)["Fitzpatrick"]
    assert _clinical("Child-Pugh B", lexicon)["Child-Pugh"]


def test_compound_name_prefers_longest_match(lexicon) -> None:
    hits = detect_eponyms("Grey Turner sign", lexicon, "en")
    surfaces = [fold(hit.matched_variant) for hit in hits]
    assert "grey turner" in surfaces


def test_is_eponym_surface(lexicon) -> None:
    assert is_eponym_surface("Takutsubo", lexicon)
    assert is_eponym_surface("Cushing", lexicon)
    assert not is_eponym_surface("NotAnEponym", lexicon)
