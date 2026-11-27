from __future__ import annotations

from fhir4sure.detectors.anchors import (
    extract_anchors,
    find_anchor_occurrences,
)


def test_extract_anchors_from_fhir_metadata() -> None:
    metadata = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Cushing"}],
            "identifier": [{"value": "85.03.12-000.88"}],
            "telecom": [
                {"system": "phone", "value": "+32 470 12 34 56"},
                {"system": "email", "value": "jean@example.be"},
            ],
            "address": [{"line": ["12 rue de la Paix"], "city": "Bruxelles"}],
        },
        "practitioner": {
            "resourceType": "Practitioner",
            "name": [{"family": "Martin", "given": ["Claire"]}],
        },
    }
    anchors = extract_anchors(metadata)
    values = {anchor.value for anchor in anchors}
    assert "Jean Cushing" in values
    assert "Cushing" in values
    assert "12 rue de la Paix" in values
    assert "Bruxelles" in values
    assert "+32 470 12 34 56" in values
    assert "jean@example.be" in values
    assert "Claire Martin" in values
    kinds = {anchor.kind for anchor in anchors}
    assert {"PATIENT", "PRACTITIONER", "LOCATION", "ADDRESS", "NATIONAL_ID"} <= kinds


def test_exact_and_fuzzy_occurrences() -> None:
    anchors = extract_anchors(
        {"patient": {"resourceType": "Patient", "name": [{"family": "Cushing"}]}}
    )
    text = "M. Cushing puis M. Cusching."
    occurrences = find_anchor_occurrences(text, anchors)
    assert len(occurrences) == 2
    assert occurrences[0].exact
    assert not occurrences[1].exact
    assert occurrences[0].pii_syntax


def test_short_tokens_are_not_fuzzy_matched() -> None:
    anchors = extract_anchors(
        {"patient": {"resourceType": "Patient", "name": [{"family": "Conn"}]}}
    )
    assert not find_anchor_occurrences("Connu depuis hier.", anchors)


def test_accent_folding() -> None:
    anchors = extract_anchors({"patient": {"resourceType": "Patient", "name": [{"family": "Léa"}]}})
    assert find_anchor_occurrences("Mme Lea est venue.", anchors)


def test_full_name_match_beats_family() -> None:
    anchors = extract_anchors(
        {
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        }
    )
    occurrences = find_anchor_occurrences("Jean Cushing est venu.", anchors)
    longest = max(occurrences, key=lambda item: item.end - item.start)
    assert longest.matched_text == "Jean Cushing"
    assert longest.exact
    assert longest.pii_syntax
