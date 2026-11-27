from __future__ import annotations

import json
from pathlib import Path

from fhir4sure.cli import main
from fhir4sure.eval.gate import run_gate

DATASET = Path(__file__).resolve().parents[1] / "datasets" / "synthetic_cases.json"


def _write_dataset(tmp_path: Path, cases: list[dict]) -> Path:
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"version": "test", "cases": cases}), encoding="utf-8")
    return path


def test_nominal_gate_passes() -> None:
    report = run_gate(DATASET)
    assert report.status == "PASS"
    assert report.case_count == 30
    assert report.passed_cases == 30
    assert report.failures == []
    assert report.expectation_failures == []
    expected = {
        "fhir_r4_validity_rate": 1.0,
        "pii_leak_rate": 0.0,
        "eponym_preservation_rate": 1.0,
        "collision_resolution_accuracy": 1.0,
        "clinical_integrity_rate": 1.0,
        "roundtrip_rehydration_rate": 1.0,
    }
    for name, value in expected.items():
        assert report.metrics[name].value == value
        assert report.metrics[name].passed


def test_gate_cli_exit_zero_and_json(capsys) -> None:
    exit_code = main(["gate", "--dataset", str(DATASET), "--json"])
    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["status"] == "PASS"
    assert payload["case_count"] == 30
    assert "Cushing" not in captured.out
    assert "Jean" not in captured.out


def test_degraded_pii_case_blocks_deploy(tmp_path, capsys) -> None:
    path = _write_dataset(
        tmp_path,
        [
            {
                "id": "degraded-pii",
                "language": "fr",
                "input": {"mode": "raw", "text": "vu avec Kevin hier."},
                "expect": {"outcome": "pseudonymized", "must_not_leak": ["Kevin"]},
            }
        ],
    )
    report = run_gate(path)
    assert report.status == "BLOCK_DEPLOY"
    assert report.metrics["pii_leak_rate"].value == 1.0
    assert any(failure["metric"] == "pii_leak_rate" for failure in report.failures)
    assert "Kevin" not in json.dumps(report.to_dict())

    exit_code = main(["gate", "--dataset", str(path), "--json"])
    assert exit_code == 2


def test_degraded_eponym_case_blocks_deploy(tmp_path) -> None:
    path = _write_dataset(
        tmp_path,
        [
            {
                "id": "degraded-eponym",
                "language": "fr",
                "input": {
                    "mode": "raw",
                    "text": "Syndrome de Cushing.",
                    "metadata": {
                        "patient": {
                            "resourceType": "Patient",
                            "name": [{"given": ["Jean"], "family": "Dupont"}],
                        }
                    },
                },
                "expect": {"outcome": "pseudonymized", "must_preserve": ["Bristol"]},
            }
        ],
    )
    report = run_gate(path)
    assert report.status == "BLOCK_DEPLOY"
    assert report.metrics["eponym_preservation_rate"].value == 0.0


def test_degraded_collision_case_blocks_deploy(tmp_path) -> None:
    path = _write_dataset(
        tmp_path,
        [
            {
                "id": "degraded-collision",
                "language": "fr",
                "input": {
                    "mode": "raw",
                    "text": "Cushing stable.",
                    "metadata": {
                        "patient": {
                            "resourceType": "Patient",
                            "name": [{"given": ["Jean"], "family": "Cushing"}],
                        }
                    },
                },
                "policy": {"ambiguity_mode": "MASK_AMBIGUOUS"},
                "expect": {
                    "outcome": "pseudonymized",
                    "collision": {"kind": "ambiguous_block"},
                },
            }
        ],
    )
    report = run_gate(path)
    assert report.status == "BLOCK_DEPLOY"
    assert report.metrics["collision_resolution_accuracy"].value == 0.0


def test_degraded_fhir_validity_blocks_deploy(tmp_path, monkeypatch) -> None:
    path = _write_dataset(
        tmp_path,
        [
            {
                "id": "degraded-fhir",
                "language": "fr",
                "input": {"mode": "raw", "text": "TA 12/8."},
                "expect": {"outcome": "pseudonymized"},
            }
        ],
    )

    import fhir4sure.eval.evaluators as evaluators

    def _always_invalid(payload):
        raise ValueError("invalid")

    monkeypatch.setattr(evaluators, "validate_fhir_payload", _always_invalid)
    report = run_gate(path)
    assert report.status == "BLOCK_DEPLOY"
    assert report.metrics["fhir_r4_validity_rate"].value == 0.0
