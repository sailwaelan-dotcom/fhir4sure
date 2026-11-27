from __future__ import annotations

import json
from pathlib import Path

from fhir4sure.cli import main


def _metadata_file(tmp_path: Path) -> Path:
    path = tmp_path / "metadata.json"
    path.write_text(
        json.dumps(
            {
                "patient": {
                    "resourceType": "Patient",
                    "name": [{"given": ["Jean"], "family": "Cushing"}],
                }
            }
        ),
        encoding="utf-8",
    )
    return path


def test_cli_pseudonymize_text(tmp_path, capsys) -> None:
    metadata = _metadata_file(tmp_path)
    exit_code = main(
        [
            "pseudonymize",
            "--text",
            "M. Cushing, syndrome de Cushing, TA 12/8.",
            "--metadata",
            str(metadata),
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "[PATIENT_1]" in captured.out
    assert "syndrome de Cushing" in captured.out
    assert "TA 12/8" in captured.out


def test_cli_blocked_conflict_exits_two(tmp_path, capsys) -> None:
    metadata = _metadata_file(tmp_path)
    exit_code = main(
        [
            "pseudonymize",
            "--text",
            "Cushing stable.",
            "--metadata",
            str(metadata),
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "BLOCK_CONFLICT" in captured.err
    assert captured.out == ""


def test_cli_json_output(tmp_path, capsys) -> None:
    metadata = _metadata_file(tmp_path)
    exit_code = main(
        [
            "pseudonymize",
            "--text",
            "M. Cushing, syndrome de Cushing.",
            "--metadata",
            str(metadata),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["outcome"] == "pseudonymized"
    assert payload["payload"]["resourceType"] == "Bundle"
    assert "sealed_context" not in payload


def test_cli_fhir_input(tmp_path, capsys) -> None:
    input_path = tmp_path / "patient.json"
    input_path.write_text(
        json.dumps(
            {
                "resourceType": "Patient",
                "id": "p1",
                "name": [{"given": ["Jean"], "family": "Cushing"}],
            }
        ),
        encoding="utf-8",
    )
    exit_code = main(["pseudonymize", "--input", str(input_path), "--json"])
    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["payload"]["name"][0]["text"] == "[PATIENT_1]"


def test_cli_sealed_context_file(tmp_path, capsys) -> None:
    metadata = _metadata_file(tmp_path)
    sealed_path = tmp_path / "sealed.txt"
    exit_code = main(
        [
            "pseudonymize",
            "--text",
            "M. Cushing, syndrome de Cushing.",
            "--metadata",
            str(metadata),
            "--json",
            "--sealed-out",
            str(sealed_path),
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    assert sealed_path.read_text(encoding="utf-8").startswith("f4s1.")
    assert "sealed_context" not in json.loads(captured.out)


def test_cli_no_seal(tmp_path, capsys) -> None:
    metadata = _metadata_file(tmp_path)
    exit_code = main(
        [
            "pseudonymize",
            "--text",
            "M. Cushing.",
            "--metadata",
            str(metadata),
            "--json",
            "--no-seal",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "sealed_context" not in json.loads(captured.out)


def test_cli_include_sealed_context(tmp_path, capsys) -> None:
    metadata = _metadata_file(tmp_path)
    exit_code = main(
        [
            "pseudonymize",
            "--text",
            "M. Cushing.",
            "--metadata",
            str(metadata),
            "--json",
            "--include-sealed-context",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out)["sealed_context"].startswith("f4s1.")
