from __future__ import annotations

from fhir4sure.detectors.anchors import extract_anchors, find_anchor_occurrences
from fhir4sure.detectors.base import Role
from fhir4sure.detectors.eponyms import detect_eponyms
from fhir4sure.detectors.structured import detect_protected_spans, detect_structured_spans
from fhir4sure.policy import DEFAULT_POLICY
from fhir4sure.resolver import resolve_spans


def _resolve(text: str, metadata: dict, lexicon, policy=DEFAULT_POLICY):
    protected = detect_protected_spans(text)
    return resolve_spans(
        text=text,
        anchor_occurrences=find_anchor_occurrences(text, extract_anchors(metadata)),
        eponym_hits=detect_eponyms(text, lexicon, "fr"),
        structured_candidates=detect_structured_spans(text, protected),
        ner_candidates=[],
        lexicon=lexicon,
        policy=policy,
        protected=protected,
    )


def test_clear_collision_is_span_selective(lexicon, cushing_patient) -> None:
    text = "M. Cushing présente un syndrome de Cushing."
    resolution = _resolve(text, cushing_patient, lexicon)
    roles = [(text[d.start : d.end], d.role) for d in resolution.decisions]
    assert ("Cushing", Role.PII) in roles
    assert ("Cushing", Role.CLINICAL_EPONYM) in roles
    assert not resolution.blocked


def test_ambiguous_collision_blocks_by_default(lexicon, cushing_patient) -> None:
    resolution = _resolve("Cushing stable à 3 mois.", cushing_patient, lexicon)
    assert resolution.blocked
    assert resolution.blocked_code.value == "BLOCK_CONFLICT"
    assert any(decision.role is Role.AMBIGUOUS for decision in resolution.decisions)


def test_ambiguous_collision_can_be_masked(lexicon, cushing_patient) -> None:
    policy = DEFAULT_POLICY.with_ambiguity_mode("MASK_AMBIGUOUS")
    resolution = _resolve("Cushing stable à 3 mois.", cushing_patient, lexicon, policy)
    assert not resolution.blocked
    assert any(decision.role is Role.AMBIGUOUS for decision in resolution.decisions)
    assert all(
        decision.role is not Role.PII
        for decision in resolution.decisions
        if decision.value == "Cushing"
    )


def test_full_name_is_pii_even_with_eponym_surface(lexicon, cushing_patient) -> None:
    text = "Jean Cushing est venu."
    resolution = _resolve(text, cushing_patient, lexicon)
    pii = [decision for decision in resolution.decisions if decision.role is Role.PII]
    assert any(decision.value == "Jean Cushing" for decision in pii)


def test_city_location_can_be_left_unmasked_by_policy(lexicon) -> None:
    metadata = {
        "patient": {"resourceType": "Patient", "name": [{"family": "Dupont"}]},
        "location": {"resourceType": "Location", "name": "Bristol"},
    }
    policy = DEFAULT_POLICY.model_copy(update={"mask_location": False})
    resolution = _resolve("Suivi Bristol.", metadata, lexicon, policy)
    assert not any(
        decision.role is Role.PII and decision.value == "Bristol"
        for decision in resolution.decisions
    )


def test_clinical_ratio_is_not_a_decision(lexicon) -> None:
    text = "TA 12/8."
    resolution = _resolve(text, {}, lexicon)
    assert not any(decision.value == "12/8" for decision in resolution.decisions)


def test_protected_span_skips_anchor(lexicon) -> None:
    metadata = {"patient": {"resourceType": "Patient", "name": [{"family": "TA"}]}}
    resolution = _resolve("TA 12/8.", metadata, lexicon)
    assert not any(decision.value == "TA" for decision in resolution.decisions)
