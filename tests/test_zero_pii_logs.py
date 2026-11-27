from __future__ import annotations

import json
import logging
from pathlib import Path

from fhir4sure.eval.evaluators import _case_policy, evaluate_case
from fhir4sure.lexicon.loader import load_lexicon
from fhir4sure.logging_utils import KindOnlyJsonFormatter
from fhir4sure.policy import DEFAULT_POLICY
from fhir4sure.proxy import get_default_keyring, pseudonymize

DATASET = Path(__file__).resolve().parents[1] / "datasets" / "synthetic_cases.json"


def _dataset_cases() -> list[dict]:
    return json.loads(DATASET.read_text(encoding="utf-8"))["cases"]


def test_no_pii_in_evaluator_logs() -> None:
    lexicon = load_lexicon()
    keyring = get_default_keyring()
    for case in _dataset_cases():
        report = evaluate_case(case, DEFAULT_POLICY, lexicon, keyring)
        must_not_leak = [str(value) for value in case.get("expect", {}).get("must_not_leak", [])]
        for line in report.logs:
            for value in must_not_leak:
                assert value not in line, case["id"]


def test_no_pii_in_manifests() -> None:
    lexicon = load_lexicon()
    keyring = get_default_keyring()
    for case in _dataset_cases():
        input_spec = case["input"]
        policy = _case_policy(DEFAULT_POLICY, case)
        result = pseudonymize(
            payload=input_spec.get("payload"),
            text=input_spec.get("text"),
            metadata=input_spec.get("metadata"),
            language=case.get("language", "fr"),
            policy=policy,
            lexicon=lexicon,
            keyring=keyring,
            request_id=f"manifest-{case['id']}",
        )
        serialized = json.dumps(result.manifest, ensure_ascii=False)
        for value in case.get("expect", {}).get("must_not_leak", []):
            assert str(value) not in serialized, case["id"]
        assert "Jean" not in serialized
        assert "Cushing" not in serialized


def test_formatter_drops_free_form_messages() -> None:
    record = logging.LogRecord(
        name="fhir4sure.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="M. Jean Cushing, NISS 85.03.12-000.88",
        args=(),
        exc_info=None,
    )
    line = KindOnlyJsonFormatter().format(record)
    assert "Jean" not in line
    assert "Cushing" not in line
    assert "85.03.12" not in line
    assert json.loads(line)["event"] == "log"
