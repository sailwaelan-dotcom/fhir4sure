from __future__ import annotations

import pytest

from fhir4sure.detectors.structured import (
    detect_structured_spans,
    validate_finess,
    validate_iban,
    validate_inami,
    validate_nhs,
    validate_nir,
    validate_niss,
    validate_rpps,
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


def test_eu_provider_and_facility_checksums_inami_rpps_finess() -> None:
    assert validate_inami("1-12345-78-001")
    assert validate_inami("1-12345-62-001")
    assert not validate_inami("1-12345-79-001")
    assert validate_rpps("10001234565")
    assert not validate_rpps("10001234560")
    assert validate_finess("750100018")
    assert validate_finess("2A0000014")
    assert validate_finess("2B0000012")
    assert not validate_finess("750100010")

    text = (
        "Prescripteur INAMI 1-12345-62-001, RPPS 10001234565, "
        "établissement FINESS 2A0000014, tél 02/764.11.11."
    )
    candidates = detect_structured_spans(text)
    sources = {c.source: c for c in candidates}
    assert "checksum_inami" in sources
    assert sources["checksum_inami"].kind == "PRACTITIONER"
    assert "checksum_rpps" in sources
    assert sources["checksum_rpps"].kind == "PRACTITIONER"
    assert "checksum_finess" in sources
    assert sources["checksum_finess"].kind == "ORGANIZATION"
    assert sources["checksum_finess"].value == "2A0000014"
    assert sources["phone"].value == "02/764.11.11"

    lot_candidates = detect_structured_spans("Lot vaccin 10001234565 administré.")
    assert not any(c.source == "checksum_rpps" for c in lot_candidates)
