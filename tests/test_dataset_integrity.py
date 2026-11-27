from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = REPO_ROOT / "datasets" / "synthetic_cases.json"


def _dataset() -> dict:
    return json.loads(DATASET_PATH.read_text(encoding="utf-8"))


def test_dataset_has_24_to_30_cases() -> None:
    data = _dataset()
    assert 24 <= len(data["cases"]) <= 30


def test_case_ids_are_unique_and_languages_cover_fr_and_en() -> None:
    cases = _dataset()["cases"]
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids))
    languages = {case["language"] for case in cases}
    assert {"fr", "en"} <= languages


def test_every_case_has_an_expected_outcome_and_input() -> None:
    for case in _dataset()["cases"]:
        assert case.get("expect", {}).get("outcome") in {"pseudonymized", "blocked"}
        input_spec = case.get("input", {})
        assert "text" in input_spec or "payload" in input_spec


def _all_case_text() -> str:
    return json.dumps(_dataset(), ensure_ascii=False)


def test_required_vectors_are_present() -> None:
    text = _all_case_text()
    required = {
        "NISS": "85.03.12-000.88",
        "NIR": "1 85 03 75 001 001 82",
        "NHS": "943 476 5919",
        "SSN": "123-45-6789",
        "IBAN": "BE68 5390 0754 7034",
        "text.div": "http://www.w3.org/1999/xhtml",
        "Reference.display": "display",
        "extension": "valueString",
        "base64 text": "SmVhbiBDdXNoaW5n",
        "PDF": "application/pdf",
        "invalid FHIR": "BLOCK_INVALID_FHIR",
        "ratio": "TA 12/8",
        "dosage": "75 mcg",
        "negation": "pas d'allergie connue",
        "typo eponym": "Takutsubo",
        "typo anchor": "Cusching",
    }
    for label, needle in required.items():
        assert needle in text, label


def test_collision_modes_are_covered() -> None:
    cases = _dataset()["cases"]
    kinds = {
        case.get("expect", {}).get("collision", {}).get("kind")
        for case in cases
        if case.get("expect", {}).get("collision")
    }
    assert {"clear", "ambiguous_block", "ambiguous_mask"} <= kinds
    assert (
        sum(
            1
            for case in cases
            if case.get("expect", {}).get("collision", {}).get("kind") == "ambiguous_block"
        )
        >= 2
    )
    assert (
        sum(
            1
            for case in cases
            if case.get("expect", {}).get("collision", {}).get("kind") == "ambiguous_mask"
        )
        >= 2
    )


def test_required_eponyms_are_preserved_somewhere() -> None:
    text = _all_case_text()
    for eponym in ("Cushing", "Gilbert", "Berger", "Bristol", "Fitzpatrick", "Wilson", "Glasgow"):
        assert eponym in text


def test_no_legacy_scribe_evaluators_in_source() -> None:
    forbidden = (
        "CRITICAL_ALLERGY_OMISSION",
        "CRITICAL_RED_FLAG_OMISSION",
        "DOSAGE_MISMATCH",
        "HALLUCINATED_MEDICATION",
        "HALLUCINATED_CONDITION",
        "NEGATION_FLIP",
    )
    source = "\n".join(
        path.read_text(encoding="utf-8") for path in (REPO_ROOT / "src").rglob("*.py")
    )
    for term in forbidden:
        assert term not in source


def test_no_fhir_rest7_or_cloud_agentic_integrations_in_source() -> None:
    source = "\n".join(
        path.read_text(encoding="utf-8") for path in (REPO_ROOT / "src").rglob("*.py")
    )
    assert "FHIR REST7" not in source
    for forbidden in ("google.cloud", "vertexai", "vertex_ai", "google.adk", "terraform"):
        assert forbidden not in source
    assert not re.search(r"\bmcp\b", source, re.IGNORECASE)


def test_runtime_dependencies_are_declared() -> None:
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for dependency in (
        "fhir.resources",
        "pydantic",
        "cryptography",
        "pyyaml",
        "fastapi",
        "uvicorn",
        "prometheus-client",
    ):
        assert dependency in pyproject


def test_dataset_is_declared_synthetic() -> None:
    assert "synthetic" in _dataset()["description"].lower()
