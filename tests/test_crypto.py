from __future__ import annotations

import pytest

from fhir4sure.crypto import (
    KeyRing,
    PseudonymizationSession,
    derive_date_delta,
    open_sealed_context,
    rehydrate_payload,
    rehydrate_text,
    seal_session,
)
from fhir4sure.errors import SealedContextError
from fhir4sure.policy import DEFAULT_POLICY


def _session(request_id: str = "req-1") -> PseudonymizationSession:
    session = PseudonymizationSession(request_id, DEFAULT_POLICY, delta_days=-45)
    session.token_for("PATIENT", "Jean Cushing")
    session.token_for("PHONE", "+32 470 12 34 56")
    session.date_shifts.append(("2025-01-15", "2025-03-01"))
    return session


def test_seal_and_open_roundtrip(keyring) -> None:
    session = _session()
    token = seal_session(session, keyring, ttl_seconds=300)
    context = open_sealed_context(token, keyring)
    assert context.request_id == "req-1"
    assert context.mapping["[PATIENT_1]"] == "Jean Cushing"
    assert context.mapping["[PHONE_1]"] == "+32 470 12 34 56"
    assert context.date_shifts == (("2025-01-15", "2025-03-01"),)
    assert context.delta_days == -45


def test_expired_context_fails_closed(keyring) -> None:
    token = seal_session(_session(), keyring, ttl_seconds=30, now=1000)
    with pytest.raises(SealedContextError) as excinfo:
        open_sealed_context(token, keyring, now=1031)
    assert excinfo.value.code.value == "SEALED_CONTEXT_EXPIRED"


def test_tampered_ciphertext_fails_closed(keyring) -> None:
    token = seal_session(_session(), keyring, ttl_seconds=300)
    prefix, kid, nonce, ciphertext = token.split(".")
    flipped = ciphertext[:-2] + ("A" if ciphertext[-2] != "A" else "B") + ciphertext[-1]
    with pytest.raises(SealedContextError) as excinfo:
        open_sealed_context(".".join([prefix, kid, nonce, flipped]), keyring)
    assert excinfo.value.code.value in {
        "SEALED_CONTEXT_TAMPERED",
        "SEALED_CONTEXT_INVALID",
    }


def test_unknown_and_revoked_kid_fail_closed(keyring) -> None:
    token = seal_session(_session(), keyring, ttl_seconds=300)
    unknown = token.replace("f4s1.k1.", "f4s1.nope.", 1)
    with pytest.raises(SealedContextError) as excinfo:
        open_sealed_context(unknown, keyring)
    assert excinfo.value.code.value == "SEALED_CONTEXT_UNKNOWN_KID"

    revoked = KeyRing(
        keys=keyring.keys,
        active_kid="k1",
        revoked_kids=frozenset({"k1"}),
    )
    with pytest.raises(SealedContextError) as excinfo:
        open_sealed_context(token, revoked)
    assert excinfo.value.code.value == "SEALED_CONTEXT_UNKNOWN_KID"


def test_key_rotation_keeps_old_contexts_open(keyring) -> None:
    token = seal_session(_session(), keyring, ttl_seconds=300)
    rotated = KeyRing(keys=keyring.keys, active_kid="k2")
    context = open_sealed_context(token, rotated)
    assert context.request_id == "req-1"


def test_malformed_context_fails_closed(keyring) -> None:
    with pytest.raises(SealedContextError) as excinfo:
        open_sealed_context("not-a-sealed-context", keyring)
    assert excinfo.value.code.value == "SEALED_CONTEXT_INVALID"


def test_rehydrate_leaves_hallucinated_placeholder(keyring) -> None:
    token = seal_session(_session(), keyring, ttl_seconds=300)
    context = open_sealed_context(token, keyring)
    result = rehydrate_text(
        "[PATIENT_1] et [PATIENT_99]",
        context.mapping,
        context.date_shifts,
    )
    assert result.text == "Jean Cushing et [PATIENT_99]"
    assert result.unknown_placeholders == ["[PATIENT_99]"]


def test_rehydrate_payload_recurses() -> None:
    payload = {"a": ["[PATIENT_1]"], "b": {"c": "[PHONE_1]"}}
    restored, result = rehydrate_payload(
        payload,
        {"[PATIENT_1]": "Jean", "[PHONE_1]": "+32"},
        (),
    )
    assert restored == {"a": ["Jean"], "b": {"c": "+32"}}
    assert result.rehydrated_count == 2


def test_date_delta_is_deterministic_and_bounded() -> None:
    first = derive_date_delta("same-request", DEFAULT_POLICY)
    second = derive_date_delta("same-request", DEFAULT_POLICY)
    assert first == second
    assert 30 <= abs(first) <= 180
    assert first != 0


def test_session_token_reuse_and_kind_scoping() -> None:
    session = PseudonymizationSession("req", DEFAULT_POLICY, delta_days=30)
    assert session.token_for("PATIENT", "Jean Cushing") == "[PATIENT_1]"
    assert session.token_for("PATIENT", "jean cushing") == "[PATIENT_1]"
    assert session.token_for("PRACTITIONER", "Jean Cushing") == "[PRACTITIONER_1]"
    assert session.token_count == 2
