"""Fail-closed error taxonomy.

Every error carries a stable code and a *kind-only* detail token. Error
objects are safe to serialise into HTTP responses and logs: they never carry
raw PII, matched surfaces, FHIR paths or exception messages.
"""

from __future__ import annotations

from enum import StrEnum


class BlockCode(StrEnum):
    """Stable failure / blocking codes exposed by the proxy."""

    BLOCK_CONFLICT = "BLOCK_CONFLICT"
    BLOCK_UNSUPPORTED_BINARY = "BLOCK_UNSUPPORTED_BINARY"
    BLOCK_INVALID_FHIR = "BLOCK_INVALID_FHIR"
    BLOCK_UNSUPPORTED_CONTENT = "BLOCK_UNSUPPORTED_CONTENT"
    BLOCK_POLICY_VIOLATION = "BLOCK_POLICY_VIOLATION"
    SEALED_CONTEXT_EXPIRED = "SEALED_CONTEXT_EXPIRED"
    SEALED_CONTEXT_TAMPERED = "SEALED_CONTEXT_TAMPERED"
    SEALED_CONTEXT_UNKNOWN_KID = "SEALED_CONTEXT_UNKNOWN_KID"
    SEALED_CONTEXT_INVALID = "SEALED_CONTEXT_INVALID"


class ErrorKind(StrEnum):
    """Controlled, kind-only vocabulary used in errors and logs."""

    AMBIGUOUS_EPONYM_COLLISION = "ambiguous_eponym_collision"
    BINARY_ATTACHMENT = "binary_attachment"
    UNDECODABLE_ATTACHMENT = "undecodable_attachment"
    INVALID_FHIR_RESOURCE = "invalid_fhir_resource"
    UNSUPPORTED_INPUT = "unsupported_input"
    INVALID_REQUEST = "invalid_request"
    UNHANDLED = "unhandled"
    EXPIRED_CONTEXT = "expired_context"
    TAMPERED_CONTEXT = "tampered_context"
    UNKNOWN_KEY = "unknown_key"
    MALFORMED_CONTEXT = "malformed_context"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    NOT_READY = "not_ready"


class Fhir4SureError(Exception):
    """Base error with a stable code and a kind-only detail token."""

    def __init__(self, code: BlockCode, kind: ErrorKind) -> None:
        super().__init__(code.value)
        self.code = code
        self.kind = kind

    def to_payload(self) -> dict[str, str]:
        """Return the kind-only representation used in HTTP 422 bodies."""

        return {"code": self.code.value, "kind": self.kind.value}


class BlockedError(Fhir4SureError):
    """A request that must not be forwarded (HTTP 422)."""


class SealedContextError(Fhir4SureError):
    """A sealed context that failed authentication, expiry or key lookup."""
