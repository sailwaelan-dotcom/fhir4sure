"""Unit and optional live-model tests for Layer 4 local NER (ADR-0004)."""

from __future__ import annotations

import concurrent.futures
import json
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from fhir4sure.crypto import KeyRing
from fhir4sure.detectors.base import Kind, Role
from fhir4sure.detectors.ner import (
    NullNerDetector,
    SpacyNerDetector,
    detect_language,
    load_ner_from_env,
)
from fhir4sure.eval.evaluators import (
    _aggregate,
    _case_policy,
    _collision_ok,
    _roundtrip_ok,
    _searchable_text,
    audit_session,
)
from fhir4sure.fhir_processor import validate_fhir_payload
from fhir4sure.lexicon.loader import load_lexicon
from fhir4sure.policy import DEFAULT_POLICY
from fhir4sure.proxy import pseudonymize, rehydrate


@dataclass
class _FakeEnt:
    text: str
    label_: str
    start_char: int
    end_char: int


@dataclass
class _FakeDoc:
    ents: list[_FakeEnt]


def _ent(text: str, needle: str, label: str, occurrence: int = 0) -> _FakeEnt:
    start = -1
    for _ in range(occurrence + 1):
        start = text.find(needle, start + 1)
        assert start != -1, f"{needle!r} not found in {text!r}"
    return _FakeEnt(text=needle, label_=label, start_char=start, end_char=start + len(needle))


def _install_fake_spacy(
    monkeypatch: pytest.MonkeyPatch,
    *,
    available: set[str],
    handlers: dict[str, Any],
    load_log: list[tuple[str, dict[str, Any]]] | None = None,
    config_by_model: dict[str, dict[str, Any]] | None = None,
    support_exclude: bool = True,
    load_delay: float = 0.0,
) -> None:
    def _load(name: str, **kwargs: Any) -> Any:
        if not support_exclude and "exclude" in kwargs:
            raise TypeError("exclude not supported")
        if load_delay:
            time.sleep(load_delay)
        if load_log is not None:
            load_log.append((name, dict(kwargs)))
        fn = handlers[name]

        class _Pipeline:
            config = (config_by_model or {}).get(name, {})

            def __call__(self, text: str) -> _FakeDoc:
                return _FakeDoc(ents=fn(text))

        return _Pipeline()

    fake_spacy = SimpleNamespace(
        load=_load,
        util=SimpleNamespace(is_package=lambda name: name in available),
    )
    monkeypatch.setitem(sys.modules, "spacy", fake_spacy)


def _has_real_spacy_models() -> bool:
    try:
        import spacy
    except ImportError:
        return False
    return bool(
        spacy.util.is_package("fr_core_news_sm") and spacy.util.is_package("en_core_web_sm")
    )


_REAL_SPACY_AVAILABLE = _has_real_spacy_models()


# ---------------------------------------------------------------------------
# Zero-ML deterministic unit tests (always run in CI)
# ---------------------------------------------------------------------------


def test_null_ner_detector_contract() -> None:
    det = NullNerDetector()
    assert det.name == "null"
    assert det.detect("Antoine fitzpatrick est Fitzpatrick VI", "fr") == []
    assert det.detect("", "auto") == []


@pytest.mark.parametrize(
    ("text", "requested", "expected"),
    [
        ("Antoine fitzpatrick est Fitzpatrick VI", "fr", "fr"),
        ("Antoine fitzpatrick est Fitzpatrick VI", "en", "en"),
        ("Antoine fitzpatrick est Fitzpatrick VI", "auto", "fr"),
        ("Antoine fitzpatrick is Fitzpatrick VI.", "auto", "en"),
        ("Seen with Sarah Connor yesterday, BP 120/80.", "auto", "en"),
        ("Denies chest pain. No history of allergy.", "auto", "en"),
        ("Consultation du 12 mars 2025. Pas d'allergie connue.", "auto", "fr"),
        ("vu avec Kevin hier", "auto", "fr"),
        ("", "auto", "fr"),
    ],
)
def test_detect_language(text: str, requested: str, expected: str) -> None:
    assert detect_language(text, requested) == expected


def test_load_ner_from_env_defaults_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    for val in ("", "null", "none", "NULL", " None "):
        assert isinstance(load_ner_from_env({"FHIR4SURE_NER_BACKEND": val}), NullNerDetector)
    assert isinstance(load_ner_from_env({}), NullNerDetector)

    with pytest.raises(ValueError, match="unsupported FHIR4SURE_NER_BACKEND"):
        load_ner_from_env({"FHIR4SURE_NER_BACKEND": "cloud_api"})

    load_log: list[tuple[str, dict[str, Any]]] = []
    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm", "en_core_web_sm"},
        handlers={"fr_core_news_sm": lambda _: [], "en_core_web_sm": lambda _: []},
        load_log=load_log,
    )
    det = load_ner_from_env(
        {
            "FHIR4SURE_NER_BACKEND": "spacy",
            "FHIR4SURE_NER_PRELOAD": "1",
        }
    )
    assert isinstance(det, SpacyNerDetector)
    assert det.name == "spacy"
    assert det.models == {"fr": "fr_core_news_sm", "en": "en_core_web_sm"}
    assert [name for name, _ in load_log] == ["fr_core_news_sm", "en_core_web_sm"]


def test_spacy_model_en_resolution_and_fail_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    # Auto-selects en_core_web_sm when installed
    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm", "en_core_web_sm"},
        handlers={"fr_core_news_sm": lambda _: [], "en_core_web_sm": lambda _: []},
    )
    det = SpacyNerDetector(model="fr_core_news_sm")
    assert det.models == {"fr": "fr_core_news_sm", "en": "en_core_web_sm"}

    # Falls back to model_fr if en_core_web_sm is not installed (and shares pipeline!)
    load_log: list[tuple[str, dict[str, Any]]] = []
    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm"},
        handlers={"fr_core_news_sm": lambda _: []},
        load_log=load_log,
    )
    det_fr_only = SpacyNerDetector(model="fr_core_news_sm", eager=True)
    assert det_fr_only.models == {"fr": "fr_core_news_sm", "en": "fr_core_news_sm"}
    assert len(load_log) == 1

    # Fails fast at __init__ when configured model is missing
    with pytest.raises(RuntimeError, match="spaCy model not installed: fr_missing_model"):
        SpacyNerDetector(model="fr_missing_model")

    with pytest.raises(RuntimeError, match="spaCy model not installed: en_missing_model"):
        SpacyNerDetector(model="fr_core_news_sm", model_en="en_missing_model")


def test_spacy_listener_fallback_and_disable_compat(monkeypatch: pytest.MonkeyPatch) -> None:
    # Model whose NER listens to a shared tok2vec reloads keeping tok2vec
    load_log: list[tuple[str, dict[str, Any]]] = []
    _install_fake_spacy(
        monkeypatch,
        available={"fr_trf_like"},
        handlers={"fr_trf_like": lambda _: []},
        load_log=load_log,
        config_by_model={
            "fr_trf_like": {
                "components": {
                    "ner": {"model": {"tok2vec": {"@architectures": "spacy.Tok2VecListener.v1"}}}
                }
            }
        },
    )
    det = SpacyNerDetector(model="fr_trf_like", eager=True)
    assert len(load_log) == 2
    assert "tok2vec" in load_log[0][1]["exclude"]
    assert "tok2vec" not in load_log[1][1]["exclude"]
    assert det.detect("test", "fr") == []

    # Minimal stub supporting only disable=
    load_log_compat: list[tuple[str, dict[str, Any]]] = []
    _install_fake_spacy(
        monkeypatch,
        available={"fr_compat"},
        handlers={"fr_compat": lambda _: []},
        load_log=load_log_compat,
        support_exclude=False,
    )
    SpacyNerDetector(model="fr_compat", eager=True)
    assert load_log_compat == [("fr_compat", {"disable": ["parser", "lemmatizer"]})]


def test_spacy_thread_safe_lazy_load_and_inference(monkeypatch: pytest.MonkeyPatch) -> None:
    load_log: list[tuple[str, dict[str, Any]]] = []
    in_flight = 0
    max_in_flight = 0
    guard = threading.Lock()

    def _fr_handler(text: str) -> list[_FakeEnt]:
        nonlocal in_flight, max_in_flight
        with guard:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
        time.sleep(0.002)
        with guard:
            in_flight -= 1
        return [_ent(text, "Claire Moreau", "PER")] if "Claire Moreau" in text else []

    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm"},
        handlers={"fr_core_news_sm": _fr_handler},
        load_log=load_log,
        load_delay=0.02,
    )
    det = SpacyNerDetector(model="fr_core_news_sm")

    def _call(idx: int) -> str:
        # Interleave FR and EN on the single shared model to prove the shared lock
        # serializes cross-language calls into the same spaCy pipeline instance.
        lang = "fr" if idx % 2 == 0 else "en"
        cands = det.detect("Vu avec Claire Moreau hier.", lang)
        assert len(cands) == 1
        return cands[0].value

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_call, range(24)))

    assert results == ["Claire Moreau"] * 24
    # Exactly one pipeline load despite 8 concurrent cold FR+EN callers
    assert len(load_log) == 1
    # Per-model inference lock serializes shared FR+EN pipeline calls safely
    assert max_in_flight == 1


def test_clinical_false_positive_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    def _noisy_model(text: str) -> list[_FakeEnt]:
        tokens = [
            ("IBAN", "ORG"),
            ("NHS", "ORG"),
            ("SSN", "ORG"),
            ("NISS", "ORG"),
            ("INAMI", "ORG"),
            ("RPPS", "ORG"),
            ("FINESS", "PER"),
            ("Bilirubine", "PER"),
            ("Lévothyroxine", "LOC"),
            ("Metformine", "LOC"),
            ("Tahor", "PER"),
            ("Doliprane 1 g", "PER"),
            ("Impression", "PER"),
            ("Clinical", "ORG"),
            ("Motif", "LOC"),
            ("Domicile", "LOC"),
            ("Antécédents", "PER"),
            ("HTA", "ORG"),
            ("BPCO", "ORG"),
            ("AVC", "ORG"),
            ("FA paroxystique", "ORG"),
            ("ECG", "ORG"),
            ("PR Normal", "ORG"),
            ("Sinus", "LOC"),
            ("Brain", "PERSON"),
            ("MS Relapse", "ORG"),
            ("BP 120/80", "ORG"),
            ("Denies", "ORG"),
            ("Thyroïdite de Hashimoto", "PER"),
            ("Amoxicilline", "PER"),
            ("Paracétamol", "PER"),
            ("Kardégic", "PER"),
            ("Doliprane", "PER"),
            ("Eliquis", "PER"),
            ("Plavix", "ORG"),
            ("Lisinopril", "PER"),
            ("Metformin", "PER"),
            ("Atorvastatin", "PER"),
            ("Apixaban", "PER"),
            ("Warfarin", "PER"),
            ("Appendicectomie", "PER"),
            ("Cholécystectomie", "PER"),
            ("Fibrillation auriculaire", "ORG"),
            ("Bilan", "PER"),
            ("Kevin", "PER"),
            ("May", "PERSON"),
        ]
        ents: list[_FakeEnt] = []
        for needle, label in tokens:
            if needle in text:
                ents.append(_ent(text, needle, label))
        return ents

    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm", "en_core_web_sm"},
        handlers={"fr_core_news_sm": _noisy_model, "en_core_web_sm": _noisy_model},
    )
    det = SpacyNerDetector("fr_core_news_sm", "en_core_web_sm")

    for clinical_text in (
        "IBAN GB82 WEST 1234.",
        "NHS number 943 476 5919. SSN 123-45-6789.",
        "NISS 85.03.12-000.88, INAMI 1-12345-78-001, RPPS 10001234565, FINESS 750100018.",
        (
            "Bilirubine stable. Lévothyroxine 75 mcg/j. "
            "Metformine 1000 mg. Tahor 20 mg. Doliprane 1 g."
        ),
        "Impression",
        "Clinical note",
        "Motif : Antécédents : HTA, BPCO, AVC, FA paroxystique. Domicile: 12 rue Pasteur.",
        "ECG: PR Normal, Sinus rhythm. Brain MRI for MS Relapse. BP 120/80. Denies chest pain.",
        "Thyroïdite de Hashimoto confirmée.",
        "Traitement par Amoxicilline, Paracétamol, Kardégic, Doliprane, Eliquis, Plavix.",
        "Medications: Lisinopril, Metformin, Atorvastatin, Apixaban, Warfarin.",
        "Antécédents : Appendicectomie, Cholécystectomie, Fibrillation auriculaire.",
        "Bilan ferrique.",
    ):
        assert det.detect(clinical_text, "fr") == [], f"FP on {clinical_text!r}"

    # Body weight (kg) and month-named persons ("May") must NOT be filtered!
    cands = det.detect("Kevin 75 kg, TA 12/8.", "fr")
    assert [(c.value, c.kind) for c in cands] == [("Kevin", Kind.PATIENT.value)]
    may_cands = det.detect("Seen with May yesterday.", "en")
    assert [(c.value, c.kind) for c in may_cands] == [("May", Kind.PATIENT.value)]


def test_boundary_cleanup_honorifics_mid_verbs_and_trailing_stopwords(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(text: str) -> list[_FakeEnt]:
        if text == "Vu avec antoine fitzpatrick hier.":
            return [_ent(text, "antoine fitzpatrick hier", "PER")]
        if text == "M. Dupont TA 12/8.":
            return [_ent(text, "M. Dupont TA", "PER")]
        if text == "Dr. House vu ce jour.":
            return [_ent(text, "Dr. House", "PER")]
        if text == "John Smith has Parkinson's disease.":
            return [_ent(text, "John Smith has Parkinson'", "PERSON")]
        if text == "Kevin coughs at night.":
            return [_ent(text, "Kevin coughs", "PERSON")]
        return []

    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm", "en_core_web_sm"},
        handlers={"fr_core_news_sm": _handler, "en_core_web_sm": _handler},
    )
    det = SpacyNerDetector("fr_core_news_sm", "en_core_web_sm")

    c1 = det.detect("Vu avec antoine fitzpatrick hier.", "fr")
    assert [(c.value, c.kind) for c in c1] == [("antoine fitzpatrick", Kind.PATIENT.value)]

    c2 = det.detect("M. Dupont TA 12/8.", "fr")
    assert [(c.value, c.kind) for c in c2] == [("Dupont", Kind.PATIENT.value)]

    c3 = det.detect("Dr. House vu ce jour.", "fr")
    assert [(c.value, c.kind) for c in c3] == [("House", Kind.PRACTITIONER.value)]

    c4 = det.detect("John Smith has Parkinson's disease.", "en")
    assert [(c.value, c.kind) for c in c4] == [("John Smith", Kind.PATIENT.value)]

    c5 = det.detect("Kevin coughs at night.", "en")
    assert [(c.value, c.kind) for c in c5] == [("Kevin", Kind.PATIENT.value)]


def test_lowercase_surname_extension_and_non_extension_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first_names = (
        "Jean",
        "Sophie",
        "Marc",
        "Sarah",
        "Mary-Jane",
        "Marie",
        "Kevin",
        "Paul",
        "John",
        "Antoine",
        "Claire",
    )

    def _first_name_only(text: str) -> list[_FakeEnt]:
        for name in first_names:
            if name in text:
                return [_ent(text, name, "PER")]
        if "Oxford" in text:
            return [_ent(text, "Oxford", "ORG")]
        return []

    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm", "en_core_web_sm"},
        handlers={"fr_core_news_sm": _first_name_only, "en_core_web_sm": _first_name_only},
    )
    det = SpacyNerDetector("fr_core_news_sm", "en_core_web_sm")

    # Positive extensions: lowercase surnames before predicate/clause boundary
    assert [c.value for c in det.detect("Jean dupont a un syndrome de Cushing.", "fr")] == [
        "Jean dupont"
    ]
    assert [c.value for c in det.detect("Sophie lefevre est venue hier.", "fr")] == [
        "Sophie lefevre"
    ]
    assert [c.value for c in det.detect("Marc o'connor vu en consultation.", "fr")] == [
        "Marc o'connor"
    ]
    assert [c.value for c in det.detect("Marc de la roche est stable.", "fr")] == [
        "Marc de la roche"
    ]
    assert [c.value for c in det.detect("Marc de la roche.", "fr")] == ["Marc de la roche"]
    assert [c.value for c in det.detect("Seen with Sarah connor yesterday.", "en")] == [
        "Sarah connor"
    ]
    assert [c.value for c in det.detect("Mary-Jane watson presented with fever.", "en")] == [
        "Mary-Jane watson"
    ]
    assert [c.value for c in det.detect("John cushing has Cushing syndrome.", "en")] == [
        "John cushing"
    ]

    # Negative guards: clinical states, weekdays, verbs, temporal adverbs, and ORG must NOT extend
    assert [c.value for c in det.detect("Marie enceinte. Suivi obstétrical.", "fr")] == ["Marie"]
    assert [c.value for c in det.detect("Jean diabétique. HbA1c 7.5%.", "fr")] == ["Jean"]
    assert [c.value for c in det.detect("Paul hypertendu. TA 15/9.", "fr")] == ["Paul"]
    assert [c.value for c in det.detect("Antoine allergique. Pas de pénicilline.", "fr")] == [
        "Antoine"
    ]
    assert [c.value for c in det.detect("Claire opérée. Cicatrice propre.", "fr")] == ["Claire"]
    assert [c.value for c in det.detect("Marie fatiguée. Bilan ferrique.", "fr")] == ["Marie"]
    assert [c.value for c in det.detect("Sarah pregnant. Routine OB visit.", "en")] == ["Sarah"]
    assert [c.value for c in det.detect("John diabetic.", "en")] == ["John"]
    assert [c.value for c in det.detect("Kevin allergic.", "en")] == ["Kevin"]
    assert [c.value for c in det.detect("Vu avec Kevin lundi.", "fr")] == ["Kevin"]
    assert [c.value for c in det.detect("Vu avec Marie mardi, contrôle jeudi.", "fr")] == ["Marie"]
    assert [c.value for c in det.detect("Seen with Sarah monday.", "en")] == ["Sarah"]
    assert [c.value for c in det.detect("Marie présente une fièvre.", "fr")] == ["Marie"]
    assert [c.value for c in det.detect("Sophie consulte pour dyspnée.", "fr")] == ["Sophie"]
    assert [c.value for c in det.detect("Kevin tousse depuis 3 jours.", "fr")] == ["Kevin"]
    assert [c.value for c in det.detect("Marie dort.", "fr")] == ["Marie"]
    assert [c.value for c in det.detect("Paul fume 10 cigarettes.", "fr")] == ["Paul"]
    assert [c.value for c in det.detect("Jean est stable à 3 mois.", "fr")] == ["Jean"]
    assert [c.value for c in det.detect("Vu avec Kevin hier.", "fr")] == ["Kevin"]
    assert [c.value for c in det.detect("Sarah is stable.", "en")] == ["Sarah"]
    assert [c.value for c in det.detect("Oxford study was published.", "en")] == ["Oxford"]


def test_allcaps_name_recovery_and_unicode_offset_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _title_sensitive(text: str) -> list[_FakeEnt]:
        ents: list[_FakeEnt] = []
        for needle, label in (
            ("Antoine Fitzpatrick", "PER"),
            ("Fitzpatrick Antoine", "PER"),
            ("Jean Dupont", "PER"),
            ("Insuffisance Cardiaque", "ORG"),
            ("Douleur Thoracique", "ORG"),
            ("Compte Rendu", "ORG"),
            ("Beta-Bloquant", "PER"),
            ("Anti-Tnf", "LOC"),
            ("Score", "ORG"),
        ):
            if needle in text:
                ents.append(_ent(text, needle, label))
        return ents

    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm"},
        handlers={"fr_core_news_sm": _title_sensitive},
    )
    det = SpacyNerDetector("fr_core_news_sm")

    for text, expected in (
        ("ANTOINE FITZPATRICK est Fitzpatrick VI.", "ANTOINE FITZPATRICK"),
        ("FITZPATRICK Antoine est Fitzpatrick VI.", "FITZPATRICK Antoine"),
        ("Straße: JEAN DUPONT est stable.", "JEAN DUPONT"),
    ):
        cands = det.detect(text, "fr")
        assert len(cands) == 1
        assert cands[0].value == expected
        assert text[cands[0].start : cands[0].end] == expected

    # ALL-CAPS clinical headings and medical compounds must NEVER be corrupted
    for banner in (
        "INSUFFISANCE CARDIAQUE CHRONIQUE DECOMPENSEE.",
        "DOULEUR THORACIQUE AIGUE. ECG NORMAL.",
        "COMPTE RENDU OPERATOIRE. SERVICE DE CARDIOLOGIE.",
        "TRAITEMENT PAR BETA-BLOQUANT ET ANTI-TNF.",
        "SCORE DE CHILD-PUGH B. SYNDROME DE CUSHING.",
    ):
        assert det.detect(banner, "fr") == [], f"ALL-CAPS heading corrupted: {banner!r}"


def test_proxy_integration_antoine_fitzpatrick_with_stale_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(text: str) -> list[_FakeEnt]:
        ents: list[_FakeEnt] = []
        if "Antoine fitzpatrick" in text:
            ents.append(_ent(text, "Antoine fitzpatrick", "PER"))
        if "Fitzpatrick VI" in text:
            ents.append(_ent(text, "Fitzpatrick VI", "PER"))
        return ents

    _install_fake_spacy(
        monkeypatch,
        available={"fr_core_news_sm"},
        handlers={"fr_core_news_sm": _handler},
    )
    ner = SpacyNerDetector("fr_core_news_sm")
    lexicon = load_lexicon()
    keyring = KeyRing.ephemeral()
    stale_metadata = {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Cushing"}],
        }
    }
    res = pseudonymize(
        text="Antoine fitzpatrick est Fitzpatrick VI",
        metadata=stale_metadata,
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        ner=ner,
    )
    assert res.outcome == "pseudonymized"
    assert res.text == "[PATIENT_1] est Fitzpatrick VI"
    assert res.manifest["ner_backend"] == "spacy"
    raw_spans = [s for s in res.manifest["spans"] if s["field"] == "raw.text"]
    assert any(s["role"] == "PII" and s["source"] == "spacy_ner" for s in raw_spans)
    assert any(s["role"] == "CLINICAL_EPONYM" for s in raw_spans)
    assert "fitzpatrick" not in json.dumps(res.manifest).lower()

    restored = rehydrate(res.sealed_context or "", text=res.text, keyring=keyring)
    assert restored.text == "Antoine fitzpatrick est Fitzpatrick VI"


# ---------------------------------------------------------------------------
# Live spaCy integration & 30-case gate tests (run when .[ner] + models exist)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _REAL_SPACY_AVAILABLE,
    reason="requires optional '.[ner]' extra with fr_core_news_sm and en_core_web_sm",
)
def test_real_spacy_qa_repro_and_adversarial_probes() -> None:
    lexicon = load_lexicon()
    keyring = KeyRing.ephemeral()
    ner = SpacyNerDetector("fr_core_news_sm", "en_core_web_sm", eager=True)
    stale_meta = {
        "patient": {"resourceType": "Patient", "name": [{"given": ["Jean"], "family": "Cushing"}]}
    }

    # Exact user QA scenario with stale Jean Cushing metadata
    for lang in ("fr", "auto"):
        for variant in (
            "Antoine fitzpatrick est Fitzpatrick VI",
            "Antoine Fitzpatrick est Fitzpatrick VI",
            "ANTOINE FITZPATRICK est Fitzpatrick VI.",
            "FITZPATRICK Antoine est Fitzpatrick VI.",
        ):
            res = pseudonymize(
                text=variant,
                metadata=stale_meta,
                language=lang,
                lexicon=lexicon,
                keyring=keyring,
                ner=ner,
            )
            assert res.outcome == "pseudonymized"
            assert res.text is not None
            assert res.text.startswith("[PATIENT_1] est Fitzpatrick VI")
            restored = rehydrate(res.sealed_context or "", text=res.text, keyring=keyring)
            assert restored.text == variant

    # Lowercase surnames + third-party unanchored names in FR and EN
    for lang, text, must_hide, must_keep in (
        (
            "fr",
            "Jean dupont a un syndrome de Cushing.",
            ["Jean", "dupont"],
            ["syndrome de Cushing"],
        ),
        ("fr", "Vu avec Kevin hier.", ["Kevin"], ["hier"]),
        (
            "fr",
            "Marie-Claire Martin présente un phototype de Fitzpatrick III.",
            ["Marie-Claire", "Martin"],
            ["phototype de Fitzpatrick III"],
        ),
        (
            "fr",
            "Accompagné de son épouse Claire Moreau à l'hôpital Erasme.",
            ["Claire Moreau", "Erasme"],
            ["épouse"],
        ),
        ("en", "Seen with Sarah connor yesterday, BP 120/80.", ["Sarah", "connor"], ["BP 120/80"]),
        (
            "auto",
            "Seen with Sarah Connor yesterday, BP 120/80.",
            ["Sarah", "Connor"],
            ["BP 120/80"],
        ),
        (
            "en",
            "John cushing has Cushing syndrome.",
            ["John", "cushing"],
            ["Cushing syndrome"],
        ),
        # Clinical states & weekdays must NEVER be erased into [PATIENT_1]
        ("fr", "Marie enceinte. Suivi obstétrical.", ["Marie"], ["enceinte", "Suivi obstétrical"]),
        ("fr", "Jean diabétique. HbA1c 7.5%.", ["Jean"], ["diabétique", "HbA1c 7.5%"]),
        ("fr", "Paul hypertendu. TA 15/9.", ["Paul"], ["hypertendu", "TA 15/9"]),
        ("fr", "Antoine allergique. Pas de pénicilline.", ["Antoine"], ["allergique"]),
        ("fr", "Claire opérée. Cicatrice propre.", ["Claire"], ["opérée", "Cicatrice propre"]),
        ("fr", "Marie fatiguée. Bilan ferrique.", ["Marie"], ["fatiguée", "Bilan ferrique"]),
        ("en", "Sarah pregnant. Routine OB visit.", ["Sarah"], ["pregnant", "Routine OB visit"]),
        ("en", "John diabetic.", ["John"], ["diabetic"]),
        ("en", "Kevin allergic.", ["Kevin"], ["allergic"]),
        ("fr", "Vu avec Kevin lundi.", ["Kevin"], ["lundi"]),
        ("fr", "Vu avec Marie mardi, contrôle jeudi.", ["Marie"], ["mardi", "jeudi"]),
        ("en", "Seen with Sarah monday.", ["Sarah"], ["monday"]),
        ("en", "Seen with May Parker yesterday.", ["May", "Parker"], ["yesterday"]),
        ("fr", "Vu avec Marguerite Dupont hier.", ["Marguerite", "Dupont"], ["hier"]),
        ("fr", "Vu avec Rose Martin hier.", ["Rose", "Martin"], ["hier"]),
        ("fr", "Vu avec Jérôme Lefèvre hier.", ["Jérôme", "Lefèvre"], ["hier"]),
    ):
        res = pseudonymize(text=text, language=lang, lexicon=lexicon, keyring=keyring, ner=ner)
        assert res.outcome == "pseudonymized"
        assert res.text is not None
        for secret in must_hide:
            assert secret not in res.text, f"{secret!r} leaked in {res.text!r}"
        for clinical in must_keep:
            assert clinical in res.text, f"{clinical!r} corrupted in {res.text!r}"

    # Clinical false-positive probes must produce zero NER candidates
    for lang, text in (
        ("fr", "Syndrome de Takutsubo documenté, FEVG 35 %, TA 12/8."),
        ("fr", "Lévothyroxine 75 mcg/j. 0.5 mg/kg IV. SpO2 88%. Pas d'allergie connue."),
        ("fr", "Bilirubine stable. CRP 12 mg/L. HbA1c 7.2%. INR 2.1. ECG normal."),
        ("fr", "Antécédents : diabète de type 2, HTA, BPCO, AVC ischémique, FA paroxystique."),
        ("fr", "Traitement : Metformine 1000 mg, Bisoprolol 5 mg, Kardégic 75 mg, Tahor 20 mg."),
        ("fr", "Traitement par Amoxicilline, Paracétamol, Kardégic, Doliprane, Eliquis, Plavix."),
        ("en", "Medications: Lisinopril, Metformin, Atorvastatin, Apixaban, Warfarin."),
        ("fr", "Antécédents : Appendicectomie, Cholécystectomie, Fibrillation auriculaire."),
        ("fr", "INSUFFISANCE CARDIAQUE CHRONIQUE DECOMPENSEE."),
        ("fr", "DOULEUR THORACIQUE AIGUE. ECG NORMAL."),
        ("fr", "COMPTE RENDU OPERATOIRE. SERVICE DE CARDIOLOGIE."),
        ("fr", "TRAITEMENT PAR BETA-BLOQUANT ET ANTI-TNF."),
        ("fr", "INAMI 1-12345-78-001, RPPS 10001234565, FINESS 750100018."),
        ("en", "Denies chest pain. No history of allergy. Negative for COVID-19. GCS 14/15."),
        ("en", "ECG: PR Normal, QTc 440 ms Sinus rhythm. MR Brain ordered for MS Relapse."),
        ("fr", "Clinical note"),
        ("fr", "Impression"),
    ):
        assert ner.detect(text, lang) == [], f"Unexpected NER FP on {text!r}"

    # SCORE DE CHILD-PUGH B. SYNDROME DE CUSHING. must survive end-to-end intact
    score_res = pseudonymize(
        text="SCORE DE CHILD-PUGH B. SYNDROME DE CUSHING.",
        language="fr",
        lexicon=lexicon,
        keyring=keyring,
        ner=ner,
    )
    assert score_res.outcome == "pseudonymized"
    assert score_res.text == "SCORE DE CHILD-PUGH B. SYNDROME DE CUSHING."


@pytest.mark.skipif(
    not _REAL_SPACY_AVAILABLE,
    reason="requires optional '.[ner]' extra with fr_core_news_sm and en_core_web_sm",
)
def test_real_spacy_passes_all_30_release_gate_cases() -> None:
    from fhir4sure.eval.evaluators import CaseReport

    lexicon = load_lexicon()
    keyring = KeyRing.ephemeral()
    ner = SpacyNerDetector("fr_core_news_sm", "en_core_web_sm", eager=True)
    dataset_path = Path(__file__).resolve().parents[1] / "datasets" / "synthetic_cases.json"
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))["cases"]

    reports: list[CaseReport] = []
    ner_decisions: list[tuple[str, str, str]] = []
    for case in cases:
        case_id = str(case["id"])
        language = str(case.get("language", "fr"))
        input_spec = case["input"]
        expect = case["expect"]
        policy = _case_policy(DEFAULT_POLICY, case)
        result = pseudonymize(
            payload=input_spec.get("payload"),
            text=input_spec.get("text"),
            metadata=input_spec.get("metadata"),
            language=language,
            policy=policy,
            lexicon=lexicon,
            keyring=keyring,
            ner=ner,
            request_id=f"ner-gate-{case_id}",
            seal=True,
        )
        for audit in result.audits:
            for d in audit.decisions:
                if d.source == "spacy_ner":
                    ner_decisions.append((case_id, audit.path, d.kind))

        search_text = _searchable_text(result)
        report = CaseReport(
            case_id=case_id,
            language=language,
            expected_outcome=str(expect.get("outcome", "pseudonymized")),
            outcome=result.outcome,
            expected_block_code=expect.get("block_code"),
            block_code=result.block_code.value if result.block_code else None,
            searchable_text=search_text,
        )
        assert result.outcome == report.expected_outcome, f"{case_id}: outcome mismatch"
        if report.expected_block_code:
            assert report.block_code == report.expected_block_code
        if result.outcome == "blocked":
            collision = expect.get("collision")
            if isinstance(collision, dict):
                report.collision_applicable = True
                report.collision_ok = _collision_ok(collision, result, search_text)
                assert report.collision_ok, f"{case_id}: blocked collision failed"
            reports.append(report)
            continue

        validate_fhir_payload(result.payload)
        report.fhir_valid = True
        leaks = audit_session(result.session) if result.session else []
        for forbidden in expect.get("must_not_leak", []):
            if str(forbidden) in search_text:
                leaks.append("pii_surface_survives")
        report.pii_leaks = len(set(leaks))
        assert report.pii_leaks == 0, f"{case_id}: leaks={leaks}"

        must_preserve = [str(v) for v in expect.get("must_preserve", [])]
        report.eponym_total = len(must_preserve)
        report.eponym_preserved = sum(1 for v in must_preserve if v in search_text)
        assert report.eponym_preserved == report.eponym_total, f"{case_id}: eponym missing"

        invariants = [str(v) for v in expect.get("clinical_invariants", [])]
        report.clinical_total = len(invariants)
        report.clinical_preserved = sum(1 for v in invariants if v in search_text)
        assert report.clinical_preserved == report.clinical_total, f"{case_id}: clinical corrupted"

        collision = expect.get("collision")
        if isinstance(collision, dict):
            report.collision_applicable = True
            report.collision_ok = _collision_ok(collision, result, search_text)
            assert report.collision_ok, f"{case_id}: collision failed"

        roundtrip = expect.get("roundtrip")
        if isinstance(roundtrip, dict):
            report.roundtrip_applicable = True
            report.roundtrip_ok = _roundtrip_ok(roundtrip, result, input_spec.get("text"), keyring)
            assert report.roundtrip_ok, f"{case_id}: roundtrip failed"

        for marker in expect.get("must_contain", []):
            assert str(marker) in search_text, f"{case_id}: missing {marker}"
        for marker in expect.get("must_not_contain", []):
            assert str(marker) not in search_text, f"{case_id}: forbidden {marker}"
        reports.append(report)

    metrics = _aggregate(reports, DEFAULT_POLICY.gate)
    assert metrics["pii_leak_rate"].value == 0.0
    assert metrics["eponym_preservation_rate"].value == 1.0
    assert metrics["collision_resolution_accuracy"].value == 1.0
    assert metrics["clinical_integrity_rate"].value == 1.0
    assert metrics["roundtrip_rehydration_rate"].value == 1.0
    assert metrics["fhir_r4_validity_rate"].value == 1.0
    assert ner_decisions == []


@pytest.mark.skipif(
    not _REAL_SPACY_AVAILABLE,
    reason="requires optional '.[ner]' extra with fr_core_news_sm and en_core_web_sm",
)
def test_real_spacy_concurrent_threadpool_safety() -> None:
    ner = SpacyNerDetector("fr_core_news_sm", "en_core_web_sm", eager=True)
    samples = [
        ("fr", "Antoine fitzpatrick est Fitzpatrick VI"),
        ("en", "Seen with Sarah connor yesterday, BP 120/80."),
        ("auto", "Jean dupont présente un syndrome de Cushing."),
        ("fr", "Lévothyroxine 75 mcg/j. Bilirubine stable."),
    ]

    def _run(i: int) -> None:
        lang, text = samples[i % len(samples)]
        cands = ner.detect(text, lang)
        for cand in cands:
            assert cand.role is Role.PII
            assert 0 <= cand.start < cand.end <= len(text)
            assert cand.value == text[cand.start : cand.end]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_run, range(64)))
