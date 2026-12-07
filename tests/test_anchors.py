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


def test_fuzzy_matching_skips_lowercase_clinical_words() -> None:
    cushing_anchors = extract_anchors(
        {"patient": {"resourceType": "Patient", "name": [{"given": ["Jean"], "family": "Cushing"}]}}
    )
    assert not find_anchor_occurrences("crushing substernal chest pain", cushing_anchors)
    boucher_anchors = extract_anchors(
        {"patient": {"resourceType": "Patient", "name": [{"given": ["Paul"], "family": "Boucher"}]}}
    )
    assert not find_anchor_occurrences("Examen de la bouche normal.", boucher_anchors)
    marchand_anchors = extract_anchors(
        {
            "practitioner": {
                "resourceType": "Practitioner",
                "name": [{"given": ["Luc"], "family": "Marchand"}],
            }
        }
    )
    assert not find_anchor_occurrences("Patient marchant sans aide.", marchand_anchors)
    # Honorific-anchored lowercase typos are still caught
    typo_occ = find_anchor_occurrences("M. cusching est revu.", cushing_anchors)
    assert len(typo_occ) == 1
    assert typo_occ[0].pii_syntax


def test_metadata_formats_reversed_names_and_residency() -> None:
    # Direct FHIR resource dict as metadata
    direct_anchors = extract_anchors(
        {"resourceType": "Patient", "name": [{"given": ["Jean"], "family": "Cushing"}]}
    )
    assert any(a.value == "Jean Cushing" for a in direct_anchors)

    # String patient_name splits into full + parts
    str_anchors = extract_anchors({"patient_name": "Jean Cushing"})
    values = {a.value for a in str_anchors}
    assert {"Jean Cushing", "Jean", "Cushing"} <= values

    # Reversed NOM Prénom & NOM, Prénom
    for sample in ("CUSHING Jean est stable.", "Cushing, Jean est stable."):
        occs = find_anchor_occurrences(sample, direct_anchors)
        assert any(o.pii_syntax and o.anchor.is_full_name for o in occs)

    # Full French honorifics & feminine residency
    monsieur_occs = find_anchor_occurrences("Monsieur Cushing consulte.", direct_anchors)
    assert any(o.pii_syntax for o in monsieur_occs)
    loc_anchors = extract_anchors({"location": {"resourceType": "Location", "name": "Bristol"}})
    loc_occs = find_anchor_occurrences("Patiente domiciliée à Bristol.", loc_anchors)
    assert loc_occs and loc_occs[0].pii_syntax


def test_single_token_given_name_does_not_split_hyphenated_compounds() -> None:
    anchors = extract_anchors(
        {"patient": {"resourceType": "Patient", "name": [{"given": ["Jean"], "family": "Cushing"}]}}
    )
    assert not find_anchor_occurrences("Jean-Michel Glasgow s'est présenté.", anchors)
    assert not find_anchor_occurrences("Transféré à Hôpital Saint-Jean.", anchors)
    # Hyphenated family name collision is still caught
    fam_occs = find_anchor_occurrences("Mme Cushing-Dupont est venue.", anchors)
    assert any(o.matched_text == "Cushing" for o in fam_occs)
    # Explicit hyphenated given name in metadata still matches
    jm_anchors = extract_anchors(
        {
            "patient": {
                "resourceType": "Patient",
                "name": [{"given": ["Jean-Michel"], "family": "Glasgow"}],
            }
        }
    )
    assert any(
        o.matched_text == "Jean-Michel"
        for o in find_anchor_occurrences("Jean-Michel est venu.", jm_anchors)
    )
