from __future__ import annotations

from datetime import date, timedelta

from fhir4sure.detectors.structured import (
    detect_dates,
    detect_protected_spans,
    detect_structured_spans,
    shift_date_string,
)


def _surfaces(text: str) -> set[str]:
    return {span.surface for span in detect_protected_spans(text)}


def test_clinical_ratios_are_protected() -> None:
    text = "TA 12/8, Apgar 9/10, GCS 14/15, acuité 10/10, testing musculaire 4/5."
    surfaces = _surfaces(text)
    assert "TA 12/8" in surfaces
    assert "Apgar 9/10" in surfaces
    assert "GCS 14/15" in surfaces
    assert "acuité 10/10" in surfaces
    assert "testing musculaire 4/5" in surfaces


def test_dosages_vitals_and_negations_are_protected() -> None:
    text = (
        "Lévothyroxine 75 mcg/j. 0.5 mg/kg IV. SpO2 88%. "
        "Pas d'allergie connue. denies chest pain. No history of allergy."
    )
    surfaces = _surfaces(text)
    assert "75 mcg/j" in surfaces
    assert "0.5 mg/kg" in surfaces
    assert "SpO2 88%" in surfaces
    assert "Pas d'allergie connue" in surfaces
    assert "denies chest pain" in surfaces
    assert "No history of allergy" in surfaces


def test_words_starting_with_pa_are_not_protected() -> None:
    # Regression: "Paix" must not be parsed as "PA" + Roman numeral IX.
    surfaces = _surfaces("Il habite au 12 rue de la Paix.")
    assert "Paix" not in surfaces


def test_dates_skip_protected_ratios() -> None:
    text = "Consultation du 12/03/2025. TA 12/8, Apgar 9/10."
    hits = detect_dates(text, detect_protected_spans(text))
    assert [hit.value for hit in hits] == ["12/03/2025"]


def test_phone_email_address_detection() -> None:
    text = "Contact +32 470 12 34 56, jean.dupont@example.be, 12 rue de la Paix."
    candidates = detect_structured_spans(text)
    kinds = {candidate.kind for candidate in candidates}
    assert {"PHONE", "EMAIL", "ADDRESS"} <= kinds


def test_shift_date_string_preserves_formats() -> None:
    delta = 30
    assert (
        shift_date_string("2025-03-12", delta)
        == (date(2025, 3, 12) + timedelta(days=delta)).isoformat()
    )
    assert shift_date_string("12/03/2025", delta) == (
        date(2025, 3, 12) + timedelta(days=delta)
    ).strftime("%d/%m/%Y")
    assert shift_date_string("2025-03-12T14:30:00Z", delta) == (
        (date(2025, 3, 12) + timedelta(days=delta)).isoformat() + "T14:30:00Z"
    )
    assert shift_date_string("1932", delta) is not None


def test_shift_date_string_rejects_invalid_dates() -> None:
    assert shift_date_string("not-a-date", 30) is None
    assert shift_date_string("2025-02-31", 30) is None


def test_intervals_are_preserved() -> None:
    first = shift_date_string("2025-01-10", 45)
    second = shift_date_string("2025-01-20", 45)
    assert first is not None and second is not None
    assert (date.fromisoformat(second) - date.fromisoformat(first)).days == 10
