"""Ephemeral RAM sessions, coherent date-shifting and AEAD sealed contexts.

Design constraints from ADR-0003:

* no database, no Redis, no disk cache;
* a per-request mapping lives only in RAM, or in a caller-held
  AES-256-GCM ``sealed_context`` with a short TTL;
* date shifts are coherent for the whole request and fully reversible;
* multi-key ``kid`` rotation is supported; revoked keys fail closed;
* hallucinated placeholders (``[PATIENT_99]``) are left untouched.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fhir4sure.detectors.base import Kind
from fhir4sure.errors import BlockCode, ErrorKind, SealedContextError
from fhir4sure.lexicon.loader import fold
from fhir4sure.policy import PrivacyPolicy
from fhir4sure.resolver import SpanDecision

_ENVELOPE_PREFIX = "f4s1"
_FALLBACK_DELTA_SECRET = secrets.token_bytes(32)
_FHIR_ID_PREFIX = {
    "Patient": "patient",
    "Practitioner": "practitioner",
    "Organization": "organization",
    "Location": "location",
}
_PLACEHOLDER_RE = re.compile(
    r"\[(PATIENT|PRACTITIONER|ORGANIZATION|LOCATION|ADDRESS|NATIONAL_ID|PHONE|EMAIL|IBAN)_(\d+)\]"
)
_KID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ALLOWED_KINDS = {
    Kind.PATIENT.value,
    Kind.PRACTITIONER.value,
    Kind.ORGANIZATION.value,
    Kind.LOCATION.value,
    Kind.ADDRESS.value,
    Kind.NATIONAL_ID.value,
    Kind.PHONE.value,
    Kind.EMAIL.value,
    Kind.IBAN.value,
}


@dataclass(frozen=True)
class MappingRecord:
    token: str
    kind: str
    value: str


@dataclass
class FieldAudit:
    """Per-field input/output pair used by the span-aware leak auditor."""

    path: str
    original: str
    output: str
    decisions: list[SpanDecision] = field(default_factory=list)


class PseudonymizationSession:
    """Per-request RAM mapping. Never persisted by the runtime."""

    def __init__(
        self,
        request_id: str,
        policy: PrivacyPolicy,
        delta_days: int | None = None,
        delta_secret: bytes | None = None,
    ) -> None:
        self.request_id = request_id
        self.policy = policy
        self.delta_days = (
            delta_days
            if delta_days is not None
            else derive_date_delta(request_id, policy, secret_key=delta_secret)
        )
        self._by_key: dict[tuple[str, str], str] = {}
        self._by_entity: dict[tuple[str, str], str] = {}
        self._records: dict[str, MappingRecord] = {}
        self._counters: Counter[str] = Counter()
        self._fhir_ids: dict[tuple[str, str], str] = {}
        self._fhir_id_counters: Counter[str] = Counter()
        self.structured_restorations: dict[str, Any] = {}
        self.date_shifts: list[tuple[str, str]] = []
        self.audits: list[FieldAudit] = []
        self.unknown_placeholders: list[str] = []

    def fhir_id_for(self, resource_type: str, original_id: str) -> str:
        """Return a consistent opaque FHIR R4B id for a sensitive resource."""

        key = (resource_type, original_id)
        existing = self._fhir_ids.get(key)
        if existing is not None:
            return existing
        self._fhir_id_counters[resource_type] += 1
        prefix = _FHIR_ID_PREFIX.get(resource_type, resource_type.lower())
        opaque = f"{prefix}-{self._fhir_id_counters[resource_type]}"
        self._fhir_ids[key] = opaque
        return opaque

    def purge(self) -> None:
        """Clear transient PII mappings from RAM at the end of a request."""

        self._by_key.clear()
        self._by_entity.clear()
        self._records.clear()
        self._counters.clear()
        self._fhir_ids.clear()
        self._fhir_id_counters.clear()
        self.structured_restorations.clear()
        self.date_shifts.clear()
        self.audits.clear()
        self.unknown_placeholders.clear()
        self.delta_days = 0

    def token_for(self, kind: str, value: str, entity_key: str | None = None) -> str:
        if kind not in _ALLOWED_KINDS:
            raise ValueError(f"unsupported token kind: {kind}")
        key = (kind, fold(value))
        if entity_key is not None:
            existing_entity = self._by_entity.get((kind, entity_key))
            if existing_entity is not None:
                self._by_key.setdefault(key, existing_entity)
                return existing_entity
        existing = self._by_key.get(key)
        if existing is not None:
            if entity_key is not None:
                self._by_entity.setdefault((kind, entity_key), existing)
            return existing
        self._counters[kind] += 1
        token = f"[{kind}_{self._counters[kind]}]"
        record = MappingRecord(token=token, kind=kind, value=value)
        self._by_key[key] = token
        if entity_key is not None:
            self._by_entity[(kind, entity_key)] = token
        self._records[token] = record
        return token

    @property
    def records(self) -> tuple[MappingRecord, ...]:
        return tuple(self._records.values())

    @property
    def counters(self) -> dict[str, int]:
        return dict(self._counters)

    @property
    def token_count(self) -> int:
        return len(self._records)

    def mapping_dict(self) -> dict[str, str]:
        return {record.token: record.value for record in self._records.values()}

    def add_field_audit(
        self, path: str, original: str, output: str, decisions: list[SpanDecision]
    ) -> None:
        self.audits.append(
            FieldAudit(path=path, original=original, output=output, decisions=decisions)
        )


def derive_date_delta(
    request_id: str,
    policy: PrivacyPolicy,
    secret_key: bytes | None = None,
) -> int:
    """Derive a keyed per-request shift in [-180,-30] U [30,180].

    Keyed HMAC-SHA256 prevents an external observer who sees ``X-Request-ID``
    from reconstructing the date offset without the server's secret key.
    """

    key = secret_key if secret_key is not None else _FALLBACK_DELTA_SECRET
    digest = hmac.new(
        key,
        f"fhir4sure:date-shift:{request_id}".encode(),
        hashlib.sha256,
    ).digest()
    value = int.from_bytes(digest[:8], "big")
    span = policy.date_shift_max_days - policy.date_shift_min_days + 1
    offset = policy.date_shift_min_days + (value % span)
    return -offset if value & 1 else offset


@dataclass(frozen=True)
class KeyRing:
    """AEAD keyset with an active kid and an explicit revocation list."""

    keys: dict[str, bytes]
    active_kid: str
    revoked_kids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.keys:
            raise ValueError("empty AEAD keyring")
        if self.active_kid not in self.keys:
            raise ValueError("active kid is not present in the keyring")
        for kid, key in self.keys.items():
            if not _KID_RE.fullmatch(kid):
                raise ValueError("invalid AEAD kid")
            if len(key) != 32:
                raise ValueError("AEAD keys must be 32 bytes")

    def key_for(self, kid: str) -> bytes:
        if kid in self.revoked_kids or kid not in self.keys:
            raise SealedContextError(BlockCode.SEALED_CONTEXT_UNKNOWN_KID, ErrorKind.UNKNOWN_KEY)
        return self.keys[kid]

    @classmethod
    def ephemeral(cls) -> KeyRing:
        kid = f"eph-{secrets.token_hex(4)}"
        return cls(keys={kid: secrets.token_bytes(32)}, active_kid=kid)

    @classmethod
    def from_env(
        cls,
        environ: dict[str, str] | None = None,
        *,
        allow_ephemeral: bool | None = None,
    ) -> KeyRing:
        env = os.environ if environ is None else environ
        raw_keys = env.get("FHIR4SURE_AEAD_KEYS")
        if not raw_keys:
            if allow_ephemeral is True:
                return cls.ephemeral()
            if allow_ephemeral is None:
                mode = env.get("FHIR4SURE_ENV", "").strip().lower()
                if mode in {"dev", "development", "test", "local"} or os.environ.get(
                    "PYTEST_CURRENT_TEST"
                ):
                    return cls.ephemeral()
            raise RuntimeError("FHIR4SURE_AEAD_KEYS is required outside dev mode")
        parsed = json.loads(raw_keys)
        if not isinstance(parsed, dict) or not parsed:
            raise ValueError("FHIR4SURE_AEAD_KEYS must be a non-empty JSON object")
        keys: dict[str, bytes] = {}
        for kid, encoded in parsed.items():
            keys[str(kid)] = base64.b64decode(str(encoded), validate=True)
        active = env.get("FHIR4SURE_AEAD_ACTIVE_KID") or next(iter(keys))
        revoked = frozenset(
            item.strip()
            for item in env.get("FHIR4SURE_AEAD_REVOKED_KIDS", "").split(",")
            if item.strip()
        )
        return cls(keys=keys, active_kid=active, revoked_kids=revoked)


@dataclass(frozen=True)
class SealedContext:
    request_id: str
    issued_at: int
    expires_at: int
    policy_version: str
    mapping: dict[str, str]
    date_shifts: tuple[tuple[str, str], ...]
    delta_days: int
    structured_restorations: dict[str, Any] = field(default_factory=dict)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def seal_session(
    session: PseudonymizationSession,
    keyring: KeyRing,
    ttl_seconds: int | None = None,
    now: float | None = None,
) -> str:
    """Encrypt the session mapping into an opaque ``sealed_context``."""

    issued_at = int(time.time() if now is None else now)
    ttl = ttl_seconds if ttl_seconds is not None else session.policy.sealed_context_ttl_seconds
    if ttl <= 0 or ttl > 3600:
        raise ValueError("sealed context TTL must be in (0, 3600]")
    payload = {
        "v": 1,
        "request_id": session.request_id,
        "issued_at": issued_at,
        "expires_at": issued_at + ttl,
        "policy_version": session.policy.policy_version,
        "delta_days": session.delta_days,
        "mapping": [
            {"token": record.token, "kind": record.kind, "value": record.value}
            for record in session.records
        ],
        "date_shifts": [[shifted, original] for shifted, original in session.date_shifts],
        "structured_fhir": session.structured_restorations,
    }
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    kid = keyring.active_kid
    key = keyring.key_for(kid)
    aad = f"{_ENVELOPE_PREFIX}.{kid}".encode("ascii")
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return f"{_ENVELOPE_PREFIX}.{kid}.{_b64url_encode(nonce)}.{_b64url_encode(ciphertext)}"


def open_sealed_context(token: str, keyring: KeyRing, now: float | None = None) -> SealedContext:
    """Authenticate, decrypt and validate a sealed context (fail-closed)."""

    parts = token.split(".")
    if len(parts) != 4 or parts[0] != _ENVELOPE_PREFIX:
        raise SealedContextError(BlockCode.SEALED_CONTEXT_INVALID, ErrorKind.MALFORMED_CONTEXT)
    _prefix, kid, encoded_nonce, encoded_ciphertext = parts
    key = keyring.key_for(kid)
    try:
        nonce = _b64url_decode(encoded_nonce)
        ciphertext = _b64url_decode(encoded_ciphertext)
        plaintext = AESGCM(key).decrypt(
            nonce, ciphertext, f"{_ENVELOPE_PREFIX}.{kid}".encode("ascii")
        )
    except (InvalidTag, ValueError) as exc:
        raise SealedContextError(
            BlockCode.SEALED_CONTEXT_TAMPERED, ErrorKind.TAMPERED_CONTEXT
        ) from exc
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SealedContextError(
            BlockCode.SEALED_CONTEXT_INVALID, ErrorKind.MALFORMED_CONTEXT
        ) from exc
    if not isinstance(payload, dict):
        raise SealedContextError(BlockCode.SEALED_CONTEXT_INVALID, ErrorKind.MALFORMED_CONTEXT)
    required = {"request_id", "issued_at", "expires_at", "policy_version", "mapping"}
    if not required.issubset(payload):
        raise SealedContextError(BlockCode.SEALED_CONTEXT_INVALID, ErrorKind.MALFORMED_CONTEXT)
    clock = time.time() if now is None else now
    if float(payload["expires_at"]) < clock:
        raise SealedContextError(BlockCode.SEALED_CONTEXT_EXPIRED, ErrorKind.EXPIRED_CONTEXT)
    mapping = {
        str(item["token"]): str(item["value"])
        for item in payload["mapping"]
        if isinstance(item, dict) and "token" in item and "value" in item
    }
    date_shifts = tuple(
        (str(item[0]), str(item[1]))
        for item in payload.get("date_shifts", [])
        if isinstance(item, list) and len(item) == 2
    )
    structured_fhir = payload.get("structured_fhir") or {}
    if not isinstance(structured_fhir, dict):
        structured_fhir = {}
    return SealedContext(
        request_id=str(payload["request_id"]),
        issued_at=int(payload["issued_at"]),
        expires_at=int(payload["expires_at"]),
        policy_version=str(payload["policy_version"]),
        mapping=mapping,
        date_shifts=date_shifts,
        delta_days=int(payload.get("delta_days", 0)),
        structured_restorations=structured_fhir,
    )


@dataclass
class RehydrationResult:
    text: str
    rehydrated_count: int
    date_restored_count: int
    unknown_placeholders: list[str]


def _restore_dates(text: str, date_shifts: Iterable[tuple[str, str]]) -> tuple[str, int]:
    mapping = {
        shifted: original for shifted, original in date_shifts if shifted and shifted != original
    }
    if not mapping:
        return text, 0
    parts: list[str] = []
    for shifted in sorted(mapping, key=len, reverse=True):
        if len(shifted) == 4 and shifted.isdigit():
            parts.append(rf"\b{re.escape(shifted)}\b(?!-\d{{2}}-\d{{2}})")
        else:
            parts.append(re.escape(shifted))
    pattern = re.compile("|".join(parts))
    restored = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal restored
        restored += 1
        return mapping[match.group(0)]

    return pattern.sub(_replace, text), restored


def rehydrate_text(
    text: str,
    mapping: dict[str, str],
    date_shifts: Iterable[tuple[str, str]] = (),
) -> RehydrationResult:
    """Restore exact minted tokens and shifted dates; leave unknown tokens."""

    unknown: list[str] = []
    rehydrated = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal rehydrated
        token = match.group(0)
        if token in mapping:
            rehydrated += 1
            return mapping[token]
        if token not in unknown:
            unknown.append(token)
        return token

    output = _PLACEHOLDER_RE.sub(replace, text)
    output, date_restored = _restore_dates(output, date_shifts)
    return RehydrationResult(
        text=output,
        rehydrated_count=rehydrated,
        date_restored_count=date_restored,
        unknown_placeholders=unknown,
    )


def rehydrate_payload(
    payload: Any,
    mapping: dict[str, str],
    date_shifts: Iterable[tuple[str, str]] = (),
) -> tuple[Any, RehydrationResult]:
    """Recursively rehydrate every string value of a JSON payload."""

    total = RehydrationResult(
        text="", rehydrated_count=0, date_restored_count=0, unknown_placeholders=[]
    )
    shifts = tuple(date_shifts)

    def walk(value: Any) -> Any:
        nonlocal total
        if isinstance(value, str):
            result = rehydrate_text(value, mapping, shifts)
            total.rehydrated_count += result.rehydrated_count
            total.date_restored_count += result.date_restored_count
            for token in result.unknown_placeholders:
                if token not in total.unknown_placeholders:
                    total.unknown_placeholders.append(token)
            return result.text
        if isinstance(value, list):
            return [walk(item) for item in value]
        if isinstance(value, dict):
            return {key: walk(item) for key, item in value.items()}
        return value

    return walk(payload), total


def mapping_from_records(records: Iterable[MappingRecord]) -> dict[str, str]:
    return {record.token: record.value for record in records}
