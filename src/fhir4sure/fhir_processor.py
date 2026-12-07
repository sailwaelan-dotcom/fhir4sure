"""HL7 FHIR R4B validation, recursive hidden-vector scrubbing and encapsulation.

Traversal is intentionally structural (dict/list walk) and then re-validated
against official ``fhir.resources`` R4B models. Every text-bearing path is
visited: ``text.div`` XHTML, ``Reference.display``, extensions, notes,
``Observation.valueString`` and Base64 text attachments. Binary attachments
fail closed with ``BLOCK_UNSUPPORTED_BINARY`` (ADR-0002).
"""

from __future__ import annotations

import base64
import binascii
import copy
import html
import re
from dataclasses import dataclass
from datetime import date
from html.parser import HTMLParser
from typing import Any

from fhir.resources.R4B import get_fhir_model_class

from fhir4sure.crypto import PseudonymizationSession
from fhir4sure.detectors.anchors import Anchor, extract_anchors
from fhir4sure.detectors.base import Kind, Role
from fhir4sure.detectors.ner import NerDetector, NullNerDetector
from fhir4sure.detectors.structured import (
    detect_dates,
    detect_protected_spans,
    parse_date_value,
    shift_date_string,
)
from fhir4sure.errors import BlockCode, BlockedError, ErrorKind
from fhir4sure.lexicon.loader import EponymLexicon, fold
from fhir4sure.policy import PrivacyPolicy
from fhir4sure.pseudonymizer import Pseudonymizer
from fhir4sure.resolver import SpanDecision

_TEXT_CONTENT_TYPES = {
    "text/plain",
    "text/markdown",
    "text/html",
    "text/csv",
    "text/xml",
    "application/json",
    "application/xml",
    "application/xhtml+xml",
    "application/fhir+json",
    "application/fhir+xml",
}

_SAFE_KEYS = {
    "resourceType",
    "id",
    "reference",
    "system",
    "code",
    "url",
    "contentType",
    "language",
    "status",
    "gender",
    "use",
    "type",
    "unit",
    "comparator",
    "canonical",
    "version",
    "versionId",
    "profile",
    "intent",
    "priority",
    "method",
    "integrity",
}

_DATE_KEYS = {
    "birthDate",
    "date",
    "authoredOn",
    "effectiveDateTime",
    "effectiveInstant",
    "issued",
    "recordedDate",
    "lastUpdated",
    "timestamp",
    "start",
    "end",
    "onsetDateTime",
    "abatementDateTime",
    "occurrenceDateTime",
    "performedDateTime",
    "valueDateTime",
    "valueInstant",
    "valueDate",
    "created",
    "received",
    "dateTime",
}

_SENSITIVE_ID_TYPES = frozenset(
    {"Patient", "RelatedPerson", "Practitioner", "Organization", "Location"}
)
_REFERENCE_RE = re.compile(r"^(?:https?://[^/\s]+(?:/[^/\s]+)*/)?([A-Z][A-Za-z]+)/([^\s/?#]+)$")
_XHTML_BLOCK_TAGS = frozenset(
    {
        "p",
        "div",
        "br",
        "li",
        "ul",
        "ol",
        "tr",
        "td",
        "th",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "dt",
        "dd",
        "dl",
        "blockquote",
        "pre",
        "section",
        "article",
        "header",
        "footer",
        "nav",
        "aside",
    }
)

_HUMAN_NAME_KEYS = {"family", "given", "prefix", "suffix", "text"}
_ADDRESS_KEYS = {"line", "city", "postalCode", "country", "text"}


@dataclass
class FhirProcessResult:
    payload: dict[str, Any]
    session: PseudonymizationSession
    text: str | None = None


def validate_fhir_payload(payload: Any) -> None:
    """Validate a JSON payload against official HL7 FHIR R4B models."""

    if not isinstance(payload, dict):
        raise BlockedError(BlockCode.BLOCK_INVALID_FHIR, ErrorKind.INVALID_FHIR_RESOURCE)
    resource_type = payload.get("resourceType")
    if not isinstance(resource_type, str) or not resource_type:
        raise BlockedError(BlockCode.BLOCK_INVALID_FHIR, ErrorKind.INVALID_FHIR_RESOURCE)
    try:
        model = get_fhir_model_class(resource_type)
        model.model_validate(payload)
        if resource_type == "Bundle":
            for entry in payload.get("entry", []) or []:
                if isinstance(entry, dict) and isinstance(entry.get("resource"), dict):
                    nested_type = entry["resource"].get("resourceType")
                    nested_model = get_fhir_model_class(nested_type)
                    nested_model.model_validate(entry["resource"])
    except BlockedError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed on any schema error
        raise BlockedError(BlockCode.BLOCK_INVALID_FHIR, ErrorKind.INVALID_FHIR_RESOURCE) from exc


def iter_resources(payload: dict[str, Any]) -> list[dict[str, Any]]:
    if payload.get("resourceType") == "Bundle":
        resources = [
            entry["resource"]
            for entry in payload.get("entry", []) or []
            if isinstance(entry, dict) and isinstance(entry.get("resource"), dict)
        ]
    else:
        resources = [payload]
    expanded: list[dict[str, Any]] = []
    for resource in resources:
        expanded.append(resource)
        for contained in resource.get("contained", []) or []:
            if isinstance(contained, dict):
                expanded.append(contained)
    return expanded


def extract_anchors_from_fhir(payload: dict[str, Any]) -> list[Anchor]:
    anchors: list[Anchor] = []
    role_for_type = {
        "Patient": "patient",
        "RelatedPerson": "related_person",
        "Practitioner": "practitioner",
        "Organization": "organization",
        "Location": "location",
    }
    for resource in iter_resources(payload):
        role = role_for_type.get(str(resource.get("resourceType", "")))
        if role is not None:
            anchors.extend(extract_anchors({role: resource}))
    unique: dict[tuple[str, str], Anchor] = {}
    for anchor in anchors:
        unique.setdefault((fold(anchor.value), anchor.kind), anchor)
    return sorted(
        unique.values(),
        key=lambda item: (-item.token_count, -len(item.value), fold(item.value)),
    )


class _XhtmlScrubber(HTMLParser):
    def __init__(self, scrub_text: Any) -> None:
        super().__init__(convert_charrefs=True)
        self._scrub_text = scrub_text
        self.tokens: list[tuple[str, str]] = []

    def _scrub_attr(self, name: str, value: str) -> str:
        lower = name.lower()
        if lower in {"title", "alt", "aria-label"} or lower.startswith("data-"):
            return self._scrub_text(value)
        if lower == "href" and value.strip().lower().startswith(("mailto:", "tel:")):
            return self._scrub_text(value)
        return value

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        rendered = [f"<{tag}"]
        for name, value in attrs:
            if value is None:
                rendered.append(f" {name}")
            else:
                value = self._scrub_attr(name, value)
                rendered.append(f' {name}="{html.escape(value, quote=True)}"')
        rendered.append(">")
        kind = "block" if tag.lower() in _XHTML_BLOCK_TAGS else "tag"
        self.tokens.append((kind, "".join(rendered)))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        rendered = [f"<{tag}"]
        for name, value in attrs:
            if value is None:
                rendered.append(f" {name}")
            else:
                value = self._scrub_attr(name, value)
                rendered.append(f' {name}="{html.escape(value, quote=True)}"')
        rendered.append("/>")
        kind = "block" if tag.lower() in _XHTML_BLOCK_TAGS else "tag"
        self.tokens.append((kind, "".join(rendered)))

    def handle_endtag(self, tag: str) -> None:
        kind = "block" if tag.lower() in _XHTML_BLOCK_TAGS else "tag"
        self.tokens.append((kind, f"</{tag}>"))

    def handle_data(self, data: str) -> None:
        if data:
            self.tokens.append(("text", data))

    def handle_comment(self, data: str) -> None:
        pass

    def handle_decl(self, decl: str) -> None:
        pass

    def handle_pi(self, data: str) -> None:
        pass


class FhirScrubber:
    def __init__(
        self,
        pseudonymizer: Pseudonymizer,
        session: PseudonymizationSession,
        policy: PrivacyPolicy,
        language: str,
    ) -> None:
        self.pseudonymizer = pseudonymizer
        self.session = session
        self.policy = policy
        self.language = language
        self._contained_id_stack: list[dict[str, str]] = []

    def scrub_resource(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._walk(
            copy.deepcopy(payload),
            path=str(payload.get("resourceType", "Resource")),
            parent_key=None,
            resource_type=str(payload.get("resourceType", "")),
        )

    def _walk(
        self,
        value: Any,
        path: str,
        parent_key: str | None,
        resource_type: str,
    ) -> Any:
        if isinstance(value, dict):
            return self._walk_dict(value, path, parent_key, resource_type)
        if isinstance(value, list):
            return [
                self._walk(item, f"{path}[{index}]", parent_key, resource_type)
                for index, item in enumerate(value)
            ]
        if isinstance(value, str):
            return self._walk_string(value, path, parent_key, resource_type)
        return value

    def _walk_dict(
        self,
        value: dict[str, Any],
        path: str,
        parent_key: str | None,
        resource_type: str,
    ) -> dict[str, Any]:
        if isinstance(value.get("resourceType"), str):
            resource_type = value["resourceType"]
        if value.get("resourceType") == "Binary" and isinstance(value.get("data"), str):
            return self._scrub_attachment(value, path, resource_type)
        if self._is_human_name(value, parent_key):
            return self._scrub_human_name(value, path, resource_type)
        if self._is_address(value, parent_key):
            return self._scrub_address(value, path, resource_type)
        if self._is_identifier(value, parent_key):
            return self._scrub_identifier(value, path, resource_type)
        if self._is_contact_point(value, parent_key):
            return self._scrub_contact_point(value, path, resource_type)
        if self._is_attachment(value, parent_key):
            return self._scrub_attachment(value, path, resource_type)
        if isinstance(value.get("div"), str) and "status" in value:
            result = dict(value)
            result["div"] = self._scrub_xhtml(value["div"], f"{path}.div")
            for key, item in value.items():
                if key == "div":
                    continue
                result[key] = self._walk(item, f"{path}.{key}", key, resource_type)
            return result

        current_type = value.get("resourceType", resource_type)
        contained_map: dict[str, str] | None = None
        if isinstance(value.get("contained"), list):
            contained_map = {}
            for item in value["contained"]:
                if isinstance(item, dict):
                    c_type = str(item.get("resourceType", ""))
                    c_id = item.get("id")
                    if isinstance(c_id, str) and c_id:
                        contained_map[c_id] = (
                            self.session.fhir_id_for(c_type, c_id)
                            if self._should_remap_id(c_type)
                            else c_id
                        )
            self._contained_id_stack.append(contained_map)
        try:
            result: dict[str, Any] = {}
            for key, item in value.items():
                if (
                    current_type in {"Patient", "RelatedPerson", "Practitioner"}
                    and self._should_mask_resource(str(current_type))
                    and key == "birthDate"
                    and isinstance(item, str)
                    and self.policy.omit_fhir_birth_date
                ):
                    decision = SpanDecision(
                        start=0,
                        end=len(item),
                        role=Role.PII,
                        kind=Kind.DATE.value,
                        value=item,
                        source="gdpr_birthdate_omission",
                        confidence=1.0,
                        replacement="",
                        out_start=0,
                        out_end=0,
                    )
                    self.session.add_field_audit(f"{path}.birthDate", item, "", [decision])
                    self.session.structured_restorations.setdefault(f"{path}.__omitted__", {})[
                        "birthDate"
                    ] = item
                    continue
                result[key] = self._walk(item, f"{path}.{key}", key, str(current_type))
            return result
        finally:
            if contained_map is not None:
                self._contained_id_stack.pop()

    def _should_mask_resource(self, resource_type: str) -> bool:
        if resource_type in {"Patient", "RelatedPerson"}:
            return True
        if resource_type in {"Practitioner", "PractitionerRole"}:
            return self.policy.mask_practitioner
        if resource_type == "Organization":
            return self.policy.mask_organization
        if resource_type == "Location":
            return self.policy.mask_location
        return False

    def _should_remap_id(self, resource_type: str) -> bool:
        if resource_type in _SENSITIVE_ID_TYPES or resource_type == "PractitionerRole":
            return self._should_mask_resource(resource_type)
        return bool(resource_type)

    def _lookup_contained_id(self, frag: str) -> str | None:
        for mapping in reversed(self._contained_id_stack):
            if frag in mapping:
                return mapping[frag]
        return None

    def _walk_string(
        self, value: str, path: str, parent_key: str | None, resource_type: str
    ) -> str:
        if parent_key == "id" and self._should_remap_id(resource_type):
            return self.session.fhir_id_for(resource_type, value)
        if parent_key == "fullUrl":
            stripped = value.strip()
            match = _REFERENCE_RE.search(stripped)
            if match and self._should_remap_id(match.group(1)):
                ref_type, ref_id = match.group(1), match.group(2)
                return f"urn:fhir4sure:{ref_type}:{self.session.fhir_id_for(ref_type, ref_id)}"
            if stripped:
                return f"urn:fhir4sure:Entry:{self.session.fhir_id_for('Entry', stripped)}"
            return value
        if parent_key == "reference":
            stripped = value.strip()
            if stripped.startswith("#") and len(stripped) > 1:
                frag = stripped[1:]
                mapped = self._lookup_contained_id(frag)
                if mapped is not None:
                    return f"#{mapped}"
                return f"#{self.session.fhir_id_for('Contained', frag)}"
            match = _REFERENCE_RE.match(stripped)
            if match and self._should_remap_id(match.group(1)):
                ref_type, ref_id = match.group(1), match.group(2)
                return f"{ref_type}/{self.session.fhir_id_for(ref_type, ref_id)}"
            return value
        if parent_key == "url" and path.endswith(".request.url"):
            stripped = value.strip()
            match = _REFERENCE_RE.match(stripped)
            if match and self._should_remap_id(match.group(1)):
                ref_type, ref_id = match.group(1), match.group(2)
                return f"{ref_type}/{self.session.fhir_id_for(ref_type, ref_id)}"
            return value
        if parent_key in {"name", "alias"} and resource_type in {
            "Organization",
            "Location",
        }:
            return self._scrub_entity_name(value, path, resource_type)
        if parent_key in _SAFE_KEYS:
            return value
        if parent_key in _DATE_KEYS:
            return self._shift_date_field(value, parent_key)
        return self._scrub_text(value, path)

    def _scrub_entity_name(self, value: str, path: str, resource_type: str) -> str:
        if not value.strip() or not self._should_mask_resource(resource_type):
            return value
        kind = Kind.ORGANIZATION.value if resource_type == "Organization" else Kind.LOCATION.value
        token = self.session.token_for(kind, value)
        decision = SpanDecision(
            start=0,
            end=len(value),
            role=Role.PII,
            kind=kind,
            value=value,
            source="structured_entity_name",
            confidence=1.0,
            replacement=token,
            out_start=0,
            out_end=len(token),
        )
        self.session.add_field_audit(path, value, token, [decision])
        return token

    @staticmethod
    def _is_human_name(value: dict[str, Any], parent_key: str | None) -> bool:
        return (
            parent_key == "name"
            and "resourceType" not in value
            and bool(_HUMAN_NAME_KEYS & set(value))
        )

    @staticmethod
    def _is_address(value: dict[str, Any], parent_key: str | None) -> bool:
        return (
            parent_key == "address"
            and "resourceType" not in value
            and bool(_ADDRESS_KEYS & set(value))
        )

    @staticmethod
    def _is_identifier(value: dict[str, Any], parent_key: str | None) -> bool:
        return parent_key == "identifier" and "value" in value and "resourceType" not in value

    @staticmethod
    def _is_contact_point(value: dict[str, Any], parent_key: str | None) -> bool:
        return parent_key == "telecom" and "value" in value and "resourceType" not in value

    @staticmethod
    def _is_attachment(value: dict[str, Any], parent_key: str | None = None) -> bool:
        if "resourceType" in value:
            return False
        if parent_key in {"extension", "modifierExtension"}:
            return False
        if any(k.startswith("value") for k in value) or "extension" in value:
            return False
        return (
            parent_key
            in {"attachment", "photo", "presentedForm", "contentAttachment", "valueAttachment"}
            or "data" in value
            or ("contentType" in value and "url" in value)
        )

    def _scrub_human_name(
        self, value: dict[str, Any], path: str, resource_type: str
    ) -> dict[str, Any]:
        family = value.get("family")
        given = value.get("given") or []
        prefix = value.get("prefix") or []
        suffix = value.get("suffix") or []
        text = value.get("text")
        if isinstance(text, str) and text.strip():
            full_name = text
            canonical_name = text
        else:
            parts: list[str] = []
            if isinstance(prefix, list):
                parts.extend(str(item) for item in prefix)
            if isinstance(given, list):
                parts.extend(str(item) for item in given)
            if isinstance(family, str):
                parts.append(family)
            if isinstance(suffix, list):
                parts.extend(str(item) for item in suffix)
            full_name = " ".join(part for part in parts if part)
            core_parts: list[str] = []
            if isinstance(given, list):
                core_parts.extend(str(item) for item in given)
            if isinstance(family, str):
                core_parts.append(family)
            canonical_name = " ".join(part for part in core_parts if part) or full_name
        if not full_name.strip():
            return value
        if resource_type == "Practitioner" and not self.policy.mask_practitioner:
            return value
        kind = Kind.PRACTITIONER.value if resource_type == "Practitioner" else Kind.PATIENT.value
        entity_key = f"{resource_type.lower()}:{fold(canonical_name)}"
        token = self.session.token_for(kind, full_name, entity_key=entity_key)
        decision = SpanDecision(
            start=0,
            end=len(full_name),
            role=Role.PII,
            kind=kind,
            value=full_name,
            source="structured_human_name",
            confidence=1.0,
            entity_key=entity_key,
            replacement=token,
            out_start=0,
            out_end=len(token),
        )
        self.session.add_field_audit(path, full_name, token, [decision])
        self.session.structured_restorations[path] = copy.deepcopy(value)
        result: dict[str, Any] = {"text": token}
        if isinstance(value.get("use"), str):
            result["use"] = value["use"]
        return result

    def _scrub_address(
        self, value: dict[str, Any], path: str, resource_type: str = "Patient"
    ) -> dict[str, Any]:
        if resource_type in {"Organization", "Location"} and not self._should_mask_resource(
            resource_type
        ):
            return value
        text = value.get("text")
        if isinstance(text, str) and text.strip():
            full_address = text
        else:
            parts: list[str] = []
            for line in value.get("line") or []:
                if isinstance(line, str):
                    parts.append(line)
            for key in ("postalCode", "city", "country"):
                item = value.get(key)
                if isinstance(item, str):
                    parts.append(item)
            full_address = " ".join(parts)
        if not full_address.strip():
            return value
        token = self.session.token_for(Kind.ADDRESS.value, full_address)
        decision = SpanDecision(
            start=0,
            end=len(full_address),
            role=Role.PII,
            kind=Kind.ADDRESS.value,
            value=full_address,
            source="structured_address",
            confidence=1.0,
            replacement=token,
            out_start=0,
            out_end=len(token),
        )
        self.session.add_field_audit(path, full_address, token, [decision])
        self.session.structured_restorations[path] = copy.deepcopy(value)
        result: dict[str, Any] = {"text": token}
        for key in ("use", "type"):
            if isinstance(value.get(key), str):
                result[key] = value[key]
        return result

    def _scrub_identifier(
        self, value: dict[str, Any], path: str, resource_type: str
    ) -> dict[str, Any]:
        raw = value.get("value")
        if not isinstance(raw, str):
            return value
        token = self.session.token_for(Kind.NATIONAL_ID.value, raw)
        decision = SpanDecision(
            start=0,
            end=len(raw),
            role=Role.PII,
            kind=Kind.NATIONAL_ID.value,
            value=raw,
            source="structured_identifier",
            confidence=1.0,
            replacement=token,
            out_start=0,
            out_end=len(token),
        )
        self.session.add_field_audit(path, raw, token, [decision])
        result = dict(value)
        result["value"] = token
        for key, item in value.items():
            if key == "value":
                continue
            result[key] = self._walk(item, f"{path}.{key}", key, resource_type)
        return result

    def _scrub_contact_point(
        self, value: dict[str, Any], path: str, resource_type: str
    ) -> dict[str, Any]:
        raw = value.get("value")
        if not isinstance(raw, str):
            return value
        if resource_type in _SENSITIVE_ID_TYPES and not self._should_mask_resource(resource_type):
            return value
        system = str(value.get("system", "")).lower()
        if system in {"phone", "fax", "sms", "pager"}:
            kind = Kind.PHONE.value
        elif system == "email":
            kind = Kind.EMAIL.value
        elif resource_type == "Practitioner":
            kind = Kind.PRACTITIONER.value
        elif resource_type == "Organization":
            kind = Kind.ORGANIZATION.value
        elif resource_type == "Location":
            kind = Kind.LOCATION.value
        else:
            kind = Kind.PATIENT.value
        token = self.session.token_for(kind, raw)
        decision = SpanDecision(
            start=0,
            end=len(raw),
            role=Role.PII,
            kind=kind,
            value=raw,
            source="structured_telecom",
            confidence=1.0,
            replacement=token,
            out_start=0,
            out_end=len(token),
        )
        self.session.add_field_audit(path, raw, token, [decision])
        result = dict(value)
        result["value"] = token
        for key, item in value.items():
            if key == "value":
                continue
            result[key] = self._walk(item, f"{path}.{key}", key, resource_type)
        return result

    def _scrub_attachment(
        self, value: dict[str, Any], path: str, resource_type: str
    ) -> dict[str, Any]:
        raw_content_type = value.get("contentType")
        data = value.get("data")
        url = value.get("url")
        if url is not None:
            raise BlockedError(BlockCode.BLOCK_UNSUPPORTED_BINARY, ErrorKind.BINARY_ATTACHMENT)
        if data is None:
            return value
        if not isinstance(raw_content_type, str) or not isinstance(data, str):
            raise BlockedError(BlockCode.BLOCK_UNSUPPORTED_BINARY, ErrorKind.BINARY_ATTACHMENT)
        content_type = raw_content_type.split(";", 1)[0].strip().lower()
        if content_type not in _TEXT_CONTENT_TYPES:
            raise BlockedError(BlockCode.BLOCK_UNSUPPORTED_BINARY, ErrorKind.BINARY_ATTACHMENT)
        try:
            decoded = base64.b64decode("".join(data.split()), validate=True)
            text = decoded.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
            raise BlockedError(
                BlockCode.BLOCK_UNSUPPORTED_BINARY, ErrorKind.UNDECODABLE_ATTACHMENT
            ) from exc
        result_text = self._scrub_text(text, f"{path}.data")
        result = dict(value)
        result["data"] = base64.b64encode(result_text.encode("utf-8")).decode("ascii")
        for key, item in value.items():
            if key == "data":
                continue
            result[key] = self._walk(item, f"{path}.{key}", key, resource_type)
        return result

    def _scrub_xhtml(self, value: str, path: str) -> str:
        parser = _XhtmlScrubber(lambda text: self._scrub_text(text, path))
        try:
            parser.feed(value)
            parser.close()
        except BlockedError:
            raise
        except Exception:  # noqa: BLE001 - privacy wins over malformed XHTML
            return self._scrub_text(value, path)

        text_nodes: list[tuple[int, int, int]] = []
        joined_parts: list[str] = []
        cursor = 0
        saw_block_since_text = False
        for idx, (tok_kind, content) in enumerate(parser.tokens):
            if tok_kind == "block":
                if text_nodes:
                    saw_block_since_text = True
            elif tok_kind == "text":
                if saw_block_since_text:
                    joined_parts.append("\n")
                    cursor += 1
                    saw_block_since_text = False
                text_nodes.append((idx, cursor, cursor + len(content)))
                joined_parts.append(content)
                cursor += len(content)

        if not text_nodes:
            return "".join(content for _, content in parser.tokens)

        joined = "".join(joined_parts)
        result = self.pseudonymizer.pseudonymize(joined, self.language, path)
        if result.blocked_code is not None:
            raise BlockedError(result.blocked_code, ErrorKind.AMBIGUOUS_EPONYM_COLLISION)

        if len(text_nodes) == 1:
            node_idx = text_nodes[0][0]
            parser.tokens[node_idx] = ("text", html.escape(result.output, quote=False))
            return "".join(content for _, content in parser.tokens)

        edits: list[tuple[int, int, str]] = [
            (d.start, d.end, d.replacement)
            for d in result.decisions
            if d.replacement is not None and d.role in {Role.PII, Role.AMBIGUOUS}
        ]
        for hit in detect_dates(
            joined,
            detect_protected_spans(joined),
            language=self.language,
            max_exposed_age=self.policy.max_exposed_age,
            age_strategy=self.policy.age_strategy,
        ):
            if any(hit.start < d.end and hit.end > d.start for d in result.decisions):
                continue
            shifted = shift_date_string(hit.value, self.session.delta_days, style=hit.style)
            if shifted is not None and shifted != hit.value:
                edits.append((hit.start, hit.end, shifted))
        edits.sort(key=lambda item: (item[0], -(item[1] - item[0])))

        for node_idx, node_start, node_end in text_nodes:
            node_text = joined[node_start:node_end]
            out_chunks: list[str] = []
            pos = node_start
            for e_start, e_end, repl in edits:
                if e_end <= node_start or e_start >= node_end:
                    continue
                if e_start >= pos:
                    out_chunks.append(node_text[pos - node_start : e_start - node_start])
                    out_chunks.append(repl)
                pos = max(pos, min(e_end, node_end))
            out_chunks.append(node_text[pos - node_start :])
            parser.tokens[node_idx] = (
                "text",
                html.escape("".join(out_chunks), quote=False),
            )
        return "".join(content for _, content in parser.tokens)

    def _scrub_text(self, value: str, path: str) -> str:
        result = self.pseudonymizer.pseudonymize(value, self.language, path)
        if result.blocked_code is not None:
            raise BlockedError(result.blocked_code, ErrorKind.AMBIGUOUS_EPONYM_COLLISION)
        return result.output

    def _shift_date_field(self, value: str, key: str) -> str:
        if key == "birthDate":
            parsed = parse_date_value(value)
            if parsed is None:
                return value
            today = date.today()
            age = today.year - parsed.year - ((today.month, today.day) < (parsed.month, parsed.day))
            if age > self.policy.max_exposed_age:
                return "1900-01-01"
        shifted = shift_date_string(value, self.session.delta_days)
        if shifted is not None and shifted != value:
            self.session.date_shifts.append((shifted, value))
        return shifted if shifted is not None else value


def _bundle_entry(resource: dict[str, Any]) -> dict[str, Any]:
    return {"resource": resource}


def build_raw_bundle(
    cleaned_text: str,
    scrubbed_patient: dict[str, Any] | None,
    language: str,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    subject_reference: str | None = None
    if scrubbed_patient is not None:
        patient_id = str(scrubbed_patient.get("id", "patient-1"))
        scrubbed_patient["id"] = patient_id
        entries.append(_bundle_entry(scrubbed_patient))
        subject_reference = f"Patient/{patient_id}"
    attachment = {
        "contentType": "text/plain; charset=utf-8",
        "language": "fr" if language == "fr" else "en",
        "data": base64.b64encode(cleaned_text.encode("utf-8")).decode("ascii"),
        "title": "Pseudonymized clinical note",
    }
    document: dict[str, Any] = {
        "resourceType": "DocumentReference",
        "id": "document-1",
        "status": "current",
        "type": {"text": "Clinical note"},
        "content": [{"attachment": attachment}],
    }
    if subject_reference:
        document["subject"] = {"reference": subject_reference}
    entries.append(_bundle_entry(document))
    bundle = {
        "resourceType": "Bundle",
        "id": "fhir4sure-bundle",
        "type": "collection",
        "entry": entries,
    }
    return bundle


class FhirProcessor:
    """Dual ingestion: native FHIR R4B or raw text encapsulated as FHIR R4B."""

    def __init__(
        self,
        lexicon: EponymLexicon,
        policy: PrivacyPolicy,
        language: str = "fr",
        ner: NerDetector | None = None,
    ) -> None:
        self.lexicon = lexicon
        self.policy = policy
        self.language = language
        self.ner = ner or NullNerDetector()

    def process_raw(
        self,
        text: str,
        metadata: dict[str, Any] | None,
        session: PseudonymizationSession,
    ) -> FhirProcessResult:
        anchors = extract_anchors(metadata)
        pseudonymizer = Pseudonymizer(session, self.lexicon, self.policy, anchors, self.ner)
        scrubber = FhirScrubber(pseudonymizer, session, self.policy, self.language)
        text_result = pseudonymizer.pseudonymize(text, self.language, "raw.text")
        if text_result.blocked_code is not None:
            raise BlockedError(text_result.blocked_code, ErrorKind.AMBIGUOUS_EPONYM_COLLISION)
        patient: dict[str, Any] | None = None
        raw_patient = (metadata or {}).get("patient")
        if isinstance(raw_patient, dict):
            candidate = copy.deepcopy(raw_patient)
            candidate.setdefault("resourceType", "Patient")
            patient = scrubber._walk(candidate, "Bundle.entry[0].resource", "resource", "Patient")
        bundle = build_raw_bundle(text_result.output, patient, self.language)
        validate_fhir_payload(bundle)
        return FhirProcessResult(payload=bundle, session=session, text=text_result.output)

    def process_fhir(
        self,
        payload: dict[str, Any],
        metadata: dict[str, Any] | None,
        session: PseudonymizationSession,
    ) -> FhirProcessResult:
        validate_fhir_payload(payload)
        anchors = extract_anchors_from_fhir(payload)
        for anchor in extract_anchors(metadata):
            if (fold(anchor.value), anchor.kind) not in {
                (fold(item.value), item.kind) for item in anchors
            }:
                anchors.append(anchor)
        pseudonymizer = Pseudonymizer(session, self.lexicon, self.policy, anchors, self.ner)
        scrubber = FhirScrubber(pseudonymizer, session, self.policy, self.language)
        output = scrubber.scrub_resource(payload)
        validate_fhir_payload(output)
        return FhirProcessResult(payload=output, session=session)


def collect_text_values(payload: Any) -> list[str]:
    """Collect every string plus decoded textual attachment for evaluation."""

    values: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, str):
            values.append(value)
            return
        if isinstance(value, list):
            for item in value:
                walk(item)
            return
        if isinstance(value, dict):
            content_type = value.get("contentType")
            data = value.get("data")
            if isinstance(content_type, str) and isinstance(data, str):
                base_type = content_type.split(";", 1)[0].strip().lower()
                if base_type in _TEXT_CONTENT_TYPES:
                    try:
                        decoded = base64.b64decode("".join(data.split()), validate=True)
                        values.append(decoded.decode("utf-8"))
                    except (binascii.Error, UnicodeDecodeError, ValueError):
                        pass
            for item in value.values():
                walk(item)

    walk(payload)
    return values


def rehydrate_fhir_payload(
    payload: Any,
    mapping: dict[str, str],
    date_shifts: Any = (),
    structured_restorations: dict[str, Any] | None = None,
) -> tuple[Any, int, int, list[str]]:
    """Rehydrate FHIR strings, structured names/addresses, and Base64 attachments."""

    from fhir4sure.crypto import rehydrate_text

    rehydrated = 0
    dates_restored = 0
    unknown: list[str] = []
    shifts = tuple(date_shifts)
    restorations = structured_restorations or {}

    def walk(value: Any, path: str) -> Any:
        nonlocal rehydrated, dates_restored
        if path in restorations and isinstance(value, dict):
            rehydrated += 1
            return copy.deepcopy(restorations[path])
        if isinstance(value, str):
            result = rehydrate_text(value, mapping, shifts)
            rehydrated += result.rehydrated_count
            dates_restored += result.date_restored_count
            for token in result.unknown_placeholders:
                if token not in unknown:
                    unknown.append(token)
            return result.text
        if isinstance(value, list):
            return [walk(item, f"{path}[{index}]") for index, item in enumerate(value)]
        if isinstance(value, dict):
            content_type = value.get("contentType")
            data = value.get("data")
            if isinstance(content_type, str) and isinstance(data, str):
                base_type = content_type.split(";", 1)[0].strip().lower()
                if base_type in _TEXT_CONTENT_TYPES:
                    try:
                        decoded = base64.b64decode("".join(data.split()), validate=True)
                        text = decoded.decode("utf-8")
                        result = rehydrate_text(text, mapping, shifts)
                        rehydrated += result.rehydrated_count
                        dates_restored += result.date_restored_count
                        for token in result.unknown_placeholders:
                            if token not in unknown:
                                unknown.append(token)
                        result_dict = dict(value)
                        result_dict["data"] = base64.b64encode(result.text.encode("utf-8")).decode(
                            "ascii"
                        )
                        for key, item in value.items():
                            if key != "data":
                                result_dict[key] = walk(item, f"{path}.{key}")
                        return result_dict
                    except (binascii.Error, UnicodeDecodeError, ValueError):
                        pass
            current_path = path if path else str(value.get("resourceType", path))
            rebuilt = {key: walk(item, f"{current_path}.{key}") for key, item in value.items()}
            omitted = restorations.get(f"{current_path}.__omitted__")
            if isinstance(omitted, dict):
                for omitted_key, omitted_value in omitted.items():
                    rebuilt[omitted_key] = copy.deepcopy(omitted_value)
                    if omitted_key == "birthDate":
                        dates_restored += 1
                    else:
                        rehydrated += 1
            return rebuilt
        return value

    root_path = str(payload.get("resourceType", "")) if isinstance(payload, dict) else ""
    output = walk(payload, root_path)
    return output, rehydrated, dates_restored, sorted(unknown)
