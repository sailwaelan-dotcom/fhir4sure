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


def test_full_name_anchor_not_split_by_honorific_and_custom_ner_respects_ambiguous(lexicon) -> None:
    from fhir4sure.detectors.base import Kind, SpanCandidate

    metadata = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Antoine"], "family": "Fitzpatrick"}],
        }
    }
    text = "M. Antoine fitzpatrick est Fitzpatrick VI."
    resolution = _resolve(text, metadata, lexicon)
    assert not resolution.blocked
    pii = [d for d in resolution.decisions if d.role is Role.PII]
    ep = [d for d in resolution.decisions if d.role is Role.CLINICAL_EPONYM]
    assert [d.value for d in pii] == ["Antoine fitzpatrick"]
    assert [d.value for d in ep] == ["Fitzpatrick"]

    # Non-"spacy_ner" custom NER must still rank below AMBIGUOUS (75) and CLINICAL_EPONYM (70)
    cushing_meta = {
        "patient": {"resourceType": "Patient", "name": [{"given": ["Jean"], "family": "Cushing"}]}
    }
    amb_text = "Cushing stable à 3 mois."
    amb_protected = detect_protected_spans(amb_text)
    amb_res = resolve_spans(
        text=amb_text,
        anchor_occurrences=find_anchor_occurrences(amb_text, extract_anchors(cushing_meta)),
        eponym_hits=detect_eponyms(amb_text, lexicon, "fr"),
        structured_candidates=detect_structured_spans(amb_text, amb_protected),
        ner_candidates=[
            SpanCandidate(
                start=0,
                end=7,
                role=Role.PII,
                kind=Kind.PATIENT.value,
                value="Cushing",
                source="custom_ner",
                confidence=0.99,
            )
        ],
        lexicon=lexicon,
        policy=DEFAULT_POLICY,
        protected=amb_protected,
    )
    assert amb_res.blocked
    assert amb_res.blocked_code is not None
    assert amb_res.blocked_code.value == "BLOCK_CONFLICT"

    # Unanchored bare lexicon eponym emitted by NER is treated as AMBIGUOUS (ADR-0005)
    unanchored_res = resolve_spans(
        text=amb_text,
        anchor_occurrences=[],
        eponym_hits=detect_eponyms(amb_text, lexicon, "fr"),
        structured_candidates=detect_structured_spans(amb_text, amb_protected),
        ner_candidates=[
            SpanCandidate(
                start=0,
                end=7,
                role=Role.PII,
                kind=Kind.ORGANIZATION.value,
                value="Cushing",
                source="spacy_ner",
                confidence=0.7,
            )
        ],
        lexicon=lexicon,
        policy=DEFAULT_POLICY,
        protected=amb_protected,
    )
    assert unanchored_res.blocked
    assert unanchored_res.blocked_code is not None
    assert unanchored_res.blocked_code.value == "BLOCK_CONFLICT"
    assert [d.role for d in unanchored_res.decisions] == [Role.AMBIGUOUS]

    # Multi-word NER full name containing an eponym surname stays PII (not AMBIGUOUS)
    full_text = "Antoine fitzpatrick est Fitzpatrick VI."
    full_protected = detect_protected_spans(full_text)
    full_res = resolve_spans(
        text=full_text,
        anchor_occurrences=[],
        eponym_hits=detect_eponyms(full_text, lexicon, "fr"),
        structured_candidates=detect_structured_spans(full_text, full_protected),
        ner_candidates=[
            SpanCandidate(
                start=0,
                end=19,
                role=Role.PII,
                kind=Kind.PATIENT.value,
                value="Antoine fitzpatrick",
                source="spacy_ner",
                confidence=0.7,
            )
        ],
        lexicon=lexicon,
        policy=DEFAULT_POLICY,
        protected=full_protected,
    )
    assert not full_res.blocked
    assert [(d.value, d.role) for d in full_res.decisions] == [
        ("Antoine fitzpatrick", Role.PII),
        ("Fitzpatrick", Role.CLINICAL_EPONYM),
    ]


def test_enclosing_ner_span_supersedes_partial_given_name_anchor(lexicon, keyring) -> None:
    from fhir4sure.detectors.base import Kind, SpanCandidate
    from fhir4sure.proxy import pseudonymize

    class _MockNer:
        name = "mock_ner"

        def __init__(self, target: str, kind: str = Kind.PATIENT.value) -> None:
            self.target = target
            self.kind = kind

        def detect(self, text: str, language: str) -> list[SpanCandidate]:
            idx = text.find(self.target)
            if idx < 0:
                return []
            return [
                SpanCandidate(
                    start=idx,
                    end=idx + len(self.target),
                    role=Role.PII,
                    kind=self.kind,
                    value=self.target,
                    source="spacy_ner",
                    confidence=0.7,
                )
            ]

    cushing_meta = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Cushing"}],
        }
    }

    # Exact QA repro: hyphenated compound name + stale "Jean Cushing" metadata
    res_jm = pseudonymize(
        text="Jean-Michel Glasgow s'est présenté à l'accueil, son score de Glasgow était de 14/15",
        metadata=cushing_meta,
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        ner=_MockNer("Jean-Michel Glasgow"),
    )
    assert res_jm.outcome == "pseudonymized"
    assert (
        res_jm.text == "[PATIENT_1] s'est présenté à l'accueil, son score de Glasgow était de 14/15"
    )

    # Third party sharing patient's given name ("Jean Dupont") must not leak surname
    res_dupont = pseudonymize(
        text="Jean Dupont est venu voir Jean Cushing.",
        metadata=cushing_meta,
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        ner=_MockNer("Jean Dupont"),
    )
    assert res_dupont.outcome == "pseudonymized"
    assert "Dupont" not in (res_dupont.text or "")
    assert "Cushing" not in (res_dupont.text or "")
    assert res_dupont.text == "[PATIENT_1] est venu voir [PATIENT_2]."

    # Organization containing patient's given name ("Hôpital Saint-Jean")
    res_org = pseudonymize(
        text="Transféré à Hôpital Saint-Jean.",
        metadata=cushing_meta,
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        ner=_MockNer("Hôpital Saint-Jean", kind=Kind.ORGANIZATION.value),
    )
    assert res_org.outcome == "pseudonymized"
    assert res_org.text == "Transféré à [ORGANIZATION_1]."
