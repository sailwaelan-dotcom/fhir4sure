from __future__ import annotations

import pytest

from fhir4sure.detectors.structured import (
    detect_structured_spans,
    validate_iban,
    validate_nhs,
    validate_nir,
    validate_niss,
    validate_ssn,
)


@pytest.mark.parametrize(
    "value",
    ["85.03.12-000.88", "85031200088", "05.06.15-001.16", "15.06.15-001.32", "05061500116"],
)
def test_niss_valid(value: str) -> None:
    assert validate_niss(value)


@pytest.mark.parametrize(
    "value",
    ["85.03.12-000.99", "85031200000", "12345678901", "201020300042"],
)
def test_niss_invalid(value: str) -> None:
    assert not validate_niss(value)


@pytest.mark.parametrize("value", ["185037500100182", "290122A00100185"])
def test_nir_valid(value: str) -> None:
    assert validate_nir(value)


@pytest.mark.parametrize("value", ["185037500100183", "990122A00100185", "123"])
def test_nir_invalid(value: str) -> None:
    assert not validate_nir(value)


def test_nhs_valid_and_invalid() -> None:
    assert validate_nhs("943 476 5919")
    assert not validate_nhs("943 476 5910")
    assert not validate_nhs("123")


def test_ssn_valid_and_invalid() -> None:
    assert validate_ssn("123-45-6789")
    assert not validate_ssn("000-12-3456")
    assert not validate_ssn("666-12-3456")
    assert not validate_ssn("123-00-6789")


def test_iban_valid_and_invalid() -> None:
    assert validate_iban("BE68 5390 0754 7034")
    assert validate_iban("GB82 WEST 1234 5698 7654 32")
    assert not validate_iban("BE68 5390 0754 7035")
    assert not validate_iban("XX00 0000 0000 0000")


def test_checksum_ids_are_detected() -> None:
    text = "NISS 85.03.12-000.88, NHS 943 476 5919, SSN 123-45-6789, IBAN BE68 5390 0754 7034."
    candidates = detect_structured_spans(text)
    sources = {candidate.source for candidate in candidates}
    assert "checksum_niss" in sources
    assert "checksum_nhs" in sources
    assert "checksum_ssn" in sources
    assert "checksum_iban" in sources


def test_invalid_niss_is_not_masked() -> None:
    text = "NISS 85.03.12-000.99."
    candidates = detect_structured_spans(text)
    assert not any(candidate.source == "checksum_niss" for candidate in candidates)
