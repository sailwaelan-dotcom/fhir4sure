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


def test_lowercase_mixed_honorific_names_and_clinical_acronym_boundaries() -> None:
    text = (
        "M. fitzpatrick est Fitzpatrick VI. "
        "M. Antoine fitzpatrick est Fitzpatrick VI. "
        "Dr. house ECG normal. M. Dupont IRM cérébrale. "
        "M. Dupont TA 12/8, SpO2 98%. M. Dupont Pas d'allergie connue. "
        "Mme de la roche, M. d'Ormesson, Mme van der Berg, M. Jean Pierre Dupont."
    )
    protected = detect_protected_spans(text)
    candidates = detect_structured_spans(text, protected)
    names = [c.value for c in candidates if c.source == "honorific_name"]
    assert "fitzpatrick" in names
    assert "Antoine fitzpatrick" in names
    assert "house" in names
    assert "Dupont" in names
    assert "de la roche" in names
    assert "d'Ormesson" in names
    assert "van der Berg" in names
    assert "Jean Pierre Dupont" in names
    assert all(
        "ECG" not in n and "IRM" not in n and "TA" not in n and "Pas" not in n for n in names
    )

    clinical_state_text = (
        "Mme Marie enceinte. M. Jean diabétique. M. Paul hypertendu. "
        "M. Antoine allergique. Mme Claire opérée. M. Kevin lundi. "
        "Ms. Sarah pregnant. Mr. John diabetic."
    )
    state_candidates = detect_structured_spans(
        clinical_state_text, detect_protected_spans(clinical_state_text)
    )
    state_names = [c.value for c in state_candidates if c.source == "honorific_name"]
    assert state_names == ["Marie", "Jean", "Paul", "Antoine", "Claire", "Kevin", "Sarah", "John"]


def test_clinical_abbreviations_not_mistaken_for_honorifics() -> None:
    text = (
        "ECG: PR Normal, QTc 440 ms Sinus rhythm. MR Brain ordered for MS Relapse. "
        "QTc 440 ms. Sinus rhythm. Marche 50 m. Après repos. "
        "M. est stable. Dr. a vu le dossier. M. présente un syndrome de Cushing."
    )
    candidates = detect_structured_spans(text, detect_protected_spans(text))
    assert not [c for c in candidates if c.source in {"honorific_name", "patient_label_name"}]


def test_address_boundaries_and_variants() -> None:
    text = (
        "Domicile: 12 rue Pasteur. Syndrome de Cushing documenté.\n"
        "12 rue de la Paix\nTA 12/8.\n"
        "12, rue de la Paix et 12 bis avenue Foch.\n"
        "45 bd. Haussmann, 75009 Paris. 221B Baker Street."
    )
    protected = detect_protected_spans(text)
    candidates = detect_structured_spans(text, protected)
    addresses = [c.value for c in candidates if c.kind == "ADDRESS"]
    assert "12 rue Pasteur" in addresses
    assert "12 rue de la Paix" in addresses
    assert "12, rue de la Paix" in addresses
    assert "12 bis avenue Foch" in addresses
    assert "45 bd. Haussmann, 75009 Paris" in addresses
    assert "221B Baker Street" in addresses


def test_hyphenated_ids_phone_disambiguation_and_dates() -> None:
    text = (
        "NIR 1-85-05-75-108-042-64, Corse 1-85-05-2A-108-042-24, "
        "IBAN BE68-5390-0754-7034, NISS 85.03.12 - 000.88, "
        "RPPS n° : 10001234565, SSN: 123456789, SSN: 123 45 6789. "
        "Tél 06 12 34 51 30, +32 475 12 34 13. "
        "Valeurs: 0.12 - 0.34 - 0.56 - 0.78 mg/L."
    )
    protected = detect_protected_spans(text)
    candidates = detect_structured_spans(text, protected)
    by_val = {c.value: c for c in candidates}
    assert by_val["1-85-05-75-108-042-64"].source == "checksum_nir"
    assert by_val["1-85-05-2A-108-042-24"].source == "checksum_nir"
    assert by_val["BE68-5390-0754-7034"].source == "checksum_iban"
    assert by_val["85.03.12 - 000.88"].source == "checksum_niss"
    assert by_val["10001234565"].source == "checksum_rpps"
    assert by_val["123456789"].source == "checksum_ssn"
    assert by_val["123 45 6789"].source == "checksum_ssn"
    assert by_val["06 12 34 51 30"].kind == "PHONE"
    assert by_val["+32 475 12 34 13"].kind == "PHONE"
    assert not any("0.12" in c.value for c in candidates)

    date_text = "Vu le 4/5/2025, 1er janvier 2025, Date of birth: 1930-05-04, DOB:1931-06-07."
    hits = detect_dates(date_text, detect_protected_spans(date_text), language="fr")
    values = [h.value for h in hits]
    assert "4/5/2025" in values
    assert "1er janvier 2025" in values
    assert "1930-05-04" in values
    assert "1931-06-07" in values


def test_safe_harbor_still_brackets_explicit_90_plus_ages() -> None:
    text = "Patient âgé de 96 ans. 94-year-old male, 92 yo female, aged 95 years."
    hits = detect_dates(
        text, detect_protected_spans(text), language="en", age_strategy="safe_harbor"
    )
    styles = [h.style for h in hits]
    assert styles.count("age_bracket:[AGE_90_PLUS]") == 4
