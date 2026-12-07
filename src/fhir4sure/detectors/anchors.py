"""Layer 1: structured anchors and bounded fuzzy matching (ADR-0004).

Anchors are extracted from FHIR ``Patient`` / ``Practitioner`` /
``Organization`` / ``Location`` resources (or equivalent raw metadata) and
then located in free text. Exact matches win; a tightly bounded edit-distance
pass catches typos such as ``Cusching`` without matching short clinical words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from fhir4sure.detectors.base import Kind
from fhir4sure.lexicon.loader import fold, fold_with_offsets

_HONORIFIC_RE = re.compile(
    r"(?:^|[^\w])(?:(?-i:M\.|MM\.|Mr|Ms|Mrs|Pr|Prof)|"
    r"(?i:Mme\.?|Mmes\.?|Mlle\.?|Dr\.?|Dre\.?|Pr\.|Prof\.|Mr\.|Mrs\.|(?-i:Ms\.|MS\.)|"
    r"Monsieur|Madame|Mademoiselle|Docteur|Professeur|Doctor|Professor|Mister))"
    r"[ \t]+(?:(?i:de[ \t]+la|de[ \t]+l['’]|van[ \t]+der|van[ \t]+den|"
    r"de|du|des|van|von|d['’])[ \t]*)?$",
)
_PATIENT_PREFIX_RE = re.compile(r"(?:^|[^\w])(?i:Patiente?)(?P<sep>[ \t]*:[ \t]*|[ \t]+)$")
_RESIDENCY_RE = re.compile(
    r"(?:habite|habitant|réside|reside|résidant|residant|vit|vive|"
    r"domicilié(?:e)?s?|domicilie(?:e)?s?|originaire|venant|based|lives?)\s+"
    r"(?:à|a|au|aux|en|de|d['’]|in)\s+$",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r"[a-z]+")
_STRING_NAME_SKIP_PARTS = frozenset(
    {
        "de",
        "du",
        "des",
        "la",
        "le",
        "les",
        "van",
        "von",
        "der",
        "den",
        "dr",
        "dre",
        "pr",
        "prof",
        "mme",
        "mlle",
        "mr",
        "mrs",
        "ms",
        "monsieur",
        "madame",
        "docteur",
        "professeur",
        "doctor",
        "professor",
    }
)

_ROLE_KEYS: dict[str, str] = {
    "patient": Kind.PATIENT.value,
    "patient_name": Kind.PATIENT.value,
    "related_person": Kind.PATIENT.value,
    "relatedperson": Kind.PATIENT.value,
    "practitioner": Kind.PRACTITIONER.value,
    "practitioner_name": Kind.PRACTITIONER.value,
    "organization": Kind.ORGANIZATION.value,
    "organization_name": Kind.ORGANIZATION.value,
    "location": Kind.LOCATION.value,
    "location_name": Kind.LOCATION.value,
    "city": Kind.LOCATION.value,
    "address": Kind.ADDRESS.value,
}


@dataclass(frozen=True)
class Anchor:
    value: str
    kind: str
    source: str
    token_count: int
    entity_key: str | None = None

    @property
    def is_full_name(self) -> bool:
        return self.kind in {Kind.PATIENT.value, Kind.PRACTITIONER.value} and self.token_count > 1


@dataclass(frozen=True)
class AnchorOccurrence:
    start: int
    end: int
    anchor: Anchor
    matched_text: str
    exact: bool
    pii_syntax: bool

    @property
    def kind(self) -> str:
        return self.anchor.kind


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _add_name(
    anchors: list[Anchor],
    value: str,
    kind: str,
    source: str,
    entity_key: str | None = None,
) -> None:
    cleaned = " ".join(value.split())
    if len(cleaned) < 3:
        return
    anchors.append(
        Anchor(
            value=cleaned,
            kind=kind,
            source=source,
            token_count=len(cleaned.split()),
            entity_key=entity_key,
        )
    )


def _add_string_person_name(
    anchors: list[Anchor],
    value: str,
    kind: str,
    source: str,
    entity_key: str | None = None,
) -> None:
    cleaned = " ".join(value.split())
    if len(cleaned) < 3:
        return
    item_key = entity_key or f"{source}:{fold(cleaned)}"
    tokens = cleaned.split()
    if len(tokens) > 1:
        _add_name(anchors, cleaned, kind, f"{source}:full", entity_key=item_key)
        for token in tokens:
            stripped = token.strip(",.;:")
            if len(stripped) >= 3 and fold(stripped) not in _STRING_NAME_SKIP_PARTS:
                _add_name(anchors, stripped, kind, f"{source}:part", entity_key=item_key)
    else:
        _add_name(anchors, cleaned, kind, source, entity_key=item_key)


def _extract_human_names(
    anchors: list[Anchor],
    names: Any,
    kind: str,
    source: str,
    entity_key: str | None = None,
) -> None:
    for idx, human_name in enumerate(_as_list(names)):
        if isinstance(human_name, str):
            _add_string_person_name(anchors, human_name, kind, source, entity_key=entity_key)
            continue
        if not isinstance(human_name, dict):
            continue
        text = human_name.get("text")
        family = human_name.get("family")
        given = [str(item) for item in _as_list(human_name.get("given"))]
        primary = (
            text
            if isinstance(text, str) and text.strip()
            else " ".join([*given, family])
            if isinstance(family, str) and family.strip()
            else f"item-{idx}"
        )
        item_key = entity_key or f"{source}:{fold(primary)}"
        if isinstance(text, str) and text.strip():
            _add_name(anchors, text, kind, f"{source}:text", entity_key=item_key)
        if isinstance(family, str) and family.strip():
            if given:
                _add_name(
                    anchors,
                    " ".join([*given, family]),
                    kind,
                    f"{source}:full",
                    entity_key=item_key,
                )
                _add_name(
                    anchors,
                    " ".join([family, *given]),
                    kind,
                    f"{source}:full",
                    entity_key=item_key,
                )
                _add_name(
                    anchors,
                    f"{family}, {' '.join(given)}",
                    kind,
                    f"{source}:full_comma",
                    entity_key=item_key,
                )
            _add_name(anchors, family, kind, f"{source}:family", entity_key=item_key)
        for given_name in given:
            _add_name(anchors, given_name, kind, f"{source}:given", entity_key=item_key)


def _extract_address(anchors: list[Anchor], addresses: Any, source: str) -> None:
    for address in _as_list(addresses):
        if isinstance(address, str):
            _add_name(anchors, address, Kind.ADDRESS.value, source)
            continue
        if not isinstance(address, dict):
            continue
        text = address.get("text")
        if isinstance(text, str) and text.strip():
            _add_name(anchors, text, Kind.ADDRESS.value, f"{source}:text")
        for line in _as_list(address.get("line")):
            if isinstance(line, str):
                _add_name(anchors, line, Kind.ADDRESS.value, f"{source}:line")
        city = address.get("city")
        if isinstance(city, str):
            _add_name(anchors, city, Kind.LOCATION.value, f"{source}:city")


def _extract_identifier(anchors: list[Anchor], identifiers: Any, source: str) -> None:
    for identifier in _as_list(identifiers):
        if isinstance(identifier, str):
            value = identifier
        elif isinstance(identifier, dict):
            value = identifier.get("value")
        else:
            continue
        if isinstance(value, str) and len(value.strip()) >= 5:
            _add_name(anchors, value, Kind.NATIONAL_ID.value, source)


def _extract_telecom(anchors: list[Anchor], telecoms: Any, source: str) -> None:
    for telecom in _as_list(telecoms):
        if not isinstance(telecom, dict):
            continue
        value = telecom.get("value")
        system = str(telecom.get("system", "")).lower()
        if not isinstance(value, str):
            continue
        if system == "phone":
            _add_name(anchors, value, Kind.PHONE.value, source)
        elif system == "email":
            _add_name(anchors, value, Kind.EMAIL.value, source)


def _extract_resource(anchors: list[Anchor], resource: dict[str, Any], fallback: str) -> None:
    resource_type = str(resource.get("resourceType", fallback))
    res_id = str(resource.get("id", "")).strip()
    if resource_type in {"Patient", "Practitioner", "RelatedPerson"}:
        kind = Kind.PRACTITIONER.value if resource_type == "Practitioner" else Kind.PATIENT.value
        _extract_human_names(
            anchors,
            resource.get("name"),
            kind,
            resource_type.lower(),
            entity_key=None,
        )
        _extract_identifier(
            anchors, resource.get("identifier"), f"{resource_type.lower()}:identifier"
        )
        _extract_telecom(anchors, resource.get("telecom"), f"{resource_type.lower()}:telecom")
        _extract_address(anchors, resource.get("address"), f"{resource_type.lower()}:address")
        if resource_type == "Patient":
            for c_idx, contact in enumerate(_as_list(resource.get("contact"))):
                if not isinstance(contact, dict):
                    continue
                contact_key = f"patient_contact:{res_id or '0'}:{c_idx}"
                _extract_human_names(
                    anchors,
                    contact.get("name"),
                    Kind.PATIENT.value,
                    "patient_contact",
                    entity_key=contact_key,
                )
                _extract_telecom(anchors, contact.get("telecom"), "patient_contact:telecom")
                _extract_address(anchors, contact.get("address"), "patient_contact:address")
    elif resource_type == "Organization":
        for name in _as_list(resource.get("name")):
            if isinstance(name, str):
                _add_name(anchors, name, Kind.ORGANIZATION.value, "organization:name")
        _extract_address(anchors, resource.get("address"), "organization:address")
        _extract_identifier(anchors, resource.get("identifier"), "organization:identifier")
    elif resource_type == "Location":
        for name in _as_list(resource.get("name")):
            if isinstance(name, str):
                _add_name(anchors, name, Kind.LOCATION.value, "location:name")
        _extract_address(anchors, resource.get("address"), "location:address")


def extract_anchors(metadata: dict[str, Any] | None) -> list[Anchor]:
    """Extract de-duplicated PII anchors from FHIR-like metadata."""

    if not metadata:
        return []
    anchors: list[Anchor] = []
    direct_type = metadata.get("resourceType")
    if isinstance(direct_type, str) and direct_type in {
        "Patient",
        "Practitioner",
        "RelatedPerson",
        "Organization",
        "Location",
    }:
        _extract_resource(anchors, metadata, direct_type)
    for key, value in metadata.items():
        kind = _ROLE_KEYS.get(key)
        if kind is None:
            continue
        if isinstance(value, str):
            if kind in {Kind.PATIENT.value, Kind.PRACTITIONER.value}:
                _add_string_person_name(anchors, value, kind, key)
            else:
                _add_name(anchors, value, kind, key)
            continue
        if isinstance(value, dict):
            _extract_resource(anchors, value, key.capitalize())
            continue
        for item in _as_list(value):
            if isinstance(item, str):
                if kind in {Kind.PATIENT.value, Kind.PRACTITIONER.value}:
                    _add_string_person_name(anchors, item, kind, key)
                else:
                    _add_name(anchors, item, kind, key)
            elif isinstance(item, dict):
                _extract_resource(anchors, item, key.capitalize())

    unique: dict[tuple[str, str], Anchor] = {}
    for anchor in anchors:
        unique.setdefault((fold(anchor.value), anchor.kind), anchor)
    ordered = sorted(
        unique.values(),
        key=lambda item: (-item.token_count, -len(item.value), fold(item.value)),
    )
    return ordered


def _compile_anchor(value: str, *, allow_hyphen_boundary: bool = True) -> re.Pattern[str] | None:
    folded = fold(value).strip()
    if not folded:
        return None
    parts = [re.escape(part) for part in folded.split()]
    boundary_left = r"(?<!\w)" if allow_hyphen_boundary else r"(?<![\w-])"
    boundary_right = r"(?!\w)" if allow_hyphen_boundary else r"(?![\w-])"
    pattern = boundary_left + r"\s+".join(parts) + boundary_right
    return re.compile(pattern)


def _orig_span(offset_map: list[tuple[int, int]], start: int, end: int) -> tuple[int, int]:
    return offset_map[start][0], offset_map[end - 1][1]


def _levenshtein(left: str, right: str, limit: int) -> int:
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    if left == right:
        return 0
    previous = list(range(len(right) + 1))
    for index, left_char in enumerate(left, start=1):
        current = [index]
        row_min = current[0]
        for col, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            value = min(previous[col] + 1, current[col - 1] + 1, previous[col - 1] + cost)
            current.append(value)
            row_min = min(row_min, value)
        if row_min > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _fuzzy_occurrences(
    text: str,
    folded_text: str,
    offset_map: list[tuple[int, int]],
    anchors: list[Anchor],
) -> list[tuple[int, int, Anchor]]:
    if not offset_map:
        return []
    candidates = [
        anchor
        for anchor in anchors
        if anchor.token_count == 1
        and " " not in anchor.value
        and len(anchor.value) >= 6
        and anchor.value.isalpha()
    ]
    if not candidates:
        return []
    by_key = {(fold(anchor.value), anchor.kind): anchor for anchor in candidates}
    occurrences: list[tuple[int, int, Anchor]] = []
    for match in _TOKEN_RE.finditer(folded_text):
        token = match.group(0)
        if len(token) < 6:
            continue
        orig_start, orig_end = _orig_span(offset_map, match.start(), match.end())
        starts_upper = orig_start < len(text) and text[orig_start].isupper()
        for (anchor_folded, _kind), anchor in by_key.items():
            if token[0] != anchor_folded[0]:
                continue
            limit = 2 if len(anchor_folded) >= 9 else 1
            if _levenshtein(token, anchor_folded, limit) <= limit:
                if (
                    anchor.source.endswith(":given")
                    and anchor.token_count == 1
                    and "-" not in anchor.value
                    and (
                        (match.start() > 0 and folded_text[match.start() - 1] == "-")
                        or (match.end() < len(folded_text) and folded_text[match.end()] == "-")
                    )
                ):
                    continue
                if not starts_upper and not _pii_syntax(text, orig_start, orig_end, anchor):
                    continue
                occurrences.append((orig_start, orig_end, anchor))
    return occurrences


def find_anchor_occurrences(text: str, anchors: list[Anchor]) -> list[AnchorOccurrence]:
    """Locate anchors in ``text`` with exact-first, bounded-fuzzy semantics."""

    if not text or not anchors:
        return []
    folded_text, offset_map = fold_with_offsets(text)
    if not offset_map:
        return []
    found: list[AnchorOccurrence] = []
    for anchor in anchors:
        allow_hyphen = not (
            anchor.source.endswith(":given") and anchor.token_count == 1 and "-" not in anchor.value
        )
        pattern = _compile_anchor(anchor.value, allow_hyphen_boundary=allow_hyphen)
        if pattern is None:
            continue
        for match in pattern.finditer(folded_text):
            start, end = _orig_span(offset_map, match.start(), match.end())
            found.append(
                AnchorOccurrence(
                    start=start,
                    end=end,
                    anchor=anchor,
                    matched_text=text[start:end],
                    exact=True,
                    pii_syntax=_pii_syntax(text, start, end, anchor),
                )
            )
    for start, end, anchor in _fuzzy_occurrences(text, folded_text, offset_map, anchors):
        found.append(
            AnchorOccurrence(
                start=start,
                end=end,
                anchor=anchor,
                matched_text=text[start:end],
                exact=False,
                pii_syntax=_pii_syntax(text, start, end, anchor),
            )
        )

    deduped: dict[tuple[int, int, str], AnchorOccurrence] = {}
    for occurrence in found:
        key = (occurrence.start, occurrence.end, occurrence.kind)
        existing = deduped.get(key)
        if existing is None or (occurrence.exact and not existing.exact):
            deduped[key] = occurrence
    return sorted(deduped.values(), key=lambda item: (item.start, -(item.end - item.start)))


def _pii_syntax(text: str, start: int, end: int, anchor: Anchor) -> bool:
    if anchor.kind == Kind.ORGANIZATION.value:
        return True
    if anchor.is_full_name:
        return True
    before = text[max(0, start - 32) : start]
    if _HONORIFIC_RE.search(before):
        return True
    patient_match = _PATIENT_PREFIX_RE.search(before)
    if (
        patient_match is not None
        and anchor.kind == Kind.PATIENT.value
        and (":" in patient_match.group("sep") or (start < len(text) and text[start].isupper()))
    ):
        return True
    if anchor.kind == Kind.LOCATION.value:
        return bool(_RESIDENCY_RE.search(before))
    return False
