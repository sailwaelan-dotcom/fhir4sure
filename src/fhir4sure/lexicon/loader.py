"""Declarative eponym lexicon loader with establishment overlay support.

The lexicon is a versioned YAML document. Load-time responsibilities:

* merge category-level syntactic triggers with entry-specific overrides;
* merge an optional establishment overlay deterministically;
* expose a case/accent-folded variant index for the eponym detector;
* compute ``lexicon_sha256`` over the *effective* lexicon so the provenance
  manifest changes whenever behaviour changes (ADR-0004 / ADR-0007).
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_LEXICON_PATH = Path(__file__).with_name("eponyms.yaml")

_CATEGORIES = {
    "scale_score",
    "pathology_syndrome",
    "sign_maneuver",
    "anatomy_procedure",
}
_RISKS = {"low", "medium", "high"}


def fold(value: str) -> str:
    """Case- and accent-fold a string for matching.

    Latin accented characters fold to their ASCII base; expansions such as
    ``ß`` -> ``ss`` are handled cleanly, and :func:`fold_with_offsets` maps
    folded indices back to original character spans.
    """

    lowered = value.casefold()
    out: list[str] = []
    for char in lowered:
        if char in {"\u2019", "\u2018", "\u02bc"}:
            out.append("'")
            continue
        decomposed = unicodedata.normalize("NFD", char)
        base = decomposed[0] if decomposed else char
        if base.isascii() or base.isalnum():
            out.append(base)
        else:
            out.append(char)
    return "".join(out)


def fold_with_offsets(value: str) -> tuple[str, list[tuple[int, int]]]:
    """Fold ``value`` while tracking ``(orig_start, orig_end)`` per folded char."""

    pieces: list[str] = []
    offsets: list[tuple[int, int]] = []
    for orig_idx, char in enumerate(value):
        folded_char = fold(char)
        if not folded_char:
            continue
        pieces.append(folded_char)
        span = (orig_idx, orig_idx + 1)
        for _ in folded_char:
            offsets.append(span)
    return "".join(pieces), offsets


@dataclass(frozen=True)
class EponymEntry:
    canonical: str
    category: str
    ambiguity_risk: str
    variants: tuple[str, ...]
    fr_triggers: tuple[str, ...]
    en_triggers: tuple[str, ...]
    lookahead: tuple[str, ...]
    numeric_argument: bool = False
    roman_argument: bool = False
    letter_argument: bool = False
    intrinsic_clinical: bool = False


@dataclass(frozen=True)
class EponymLexicon:
    version: str
    entries: tuple[EponymEntry, ...]
    variant_index: dict[str, tuple[EponymEntry, ...]]
    surface_folded: frozenset[str]
    sha256: str

    @property
    def size(self) -> int:
        return len(self.entries)

    def entries_for_folded_variant(self, variant: str) -> tuple[EponymEntry, ...]:
        return self.variant_index.get(fold(variant), ())


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


def _union(*groups: list[str]) -> list[str]:
    seen: dict[str, str] = {}
    for group in groups:
        for item in group:
            seen.setdefault(fold(item), item)
    return sorted(seen.values(), key=fold)


def _read_source(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle) if path.suffix.lower() == ".json" else yaml.safe_load(handle)
    if not isinstance(data, dict) or "entries" not in data:
        raise ValueError(f"invalid eponym lexicon: {path.name}")
    return data


def _merge_defaults(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for section in ("fr_triggers", "en_triggers", "lookahead"):
        base_section = base.get(section, {}) or {}
        overlay_section = overlay.get(section, {}) or {}
        categories = set(base_section) | set(overlay_section)
        merged[section] = {
            category: _union(
                _as_list(base_section.get(category)),
                _as_list(overlay_section.get(category)),
            )
            for category in categories
        }
    return merged


def _merge_entry(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if key in {"variants", "fr_triggers", "en_triggers", "lookahead"}:
            merged[key] = _union(_as_list(merged.get(key)), _as_list(value))
        else:
            merged[key] = value
    return merged


def _merge_entries(
    base_entries: list[dict[str, Any]], overlay_entries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    by_key: dict[str, dict[str, Any]] = {}
    for entry in base_entries:
        by_key[fold(str(entry.get("canonical", "")))] = dict(entry)
    for entry in overlay_entries:
        key = fold(str(entry.get("canonical", "")))
        if key in by_key:
            by_key[key] = _merge_entry(by_key[key], entry)
        else:
            by_key[key] = dict(entry)
    return list(by_key.values())


def _build_entries(
    raw_entries: list[dict[str, Any]], defaults: dict[str, Any]
) -> list[EponymEntry]:
    entries: list[EponymEntry] = []
    for item in raw_entries:
        canonical = str(item.get("canonical", "")).strip()
        category = str(item.get("category", "")).strip()
        risk = str(item.get("ambiguity_risk", "medium")).strip()
        if not canonical:
            raise ValueError("eponym entry without canonical name")
        if category not in _CATEGORIES:
            raise ValueError(f"invalid eponym category for {canonical}")
        if risk not in _RISKS:
            raise ValueError(f"invalid ambiguity_risk for {canonical}")
        variants = _union([canonical], _as_list(item.get("variants")))
        fr_triggers = _union(
            _as_list(defaults.get("fr_triggers", {}).get(category)),
            _as_list(item.get("fr_triggers")),
        )
        en_triggers = _union(
            _as_list(defaults.get("en_triggers", {}).get(category)),
            _as_list(item.get("en_triggers")),
        )
        lookahead = _union(
            _as_list(defaults.get("lookahead", {}).get(category)),
            _as_list(item.get("lookahead")),
        )
        entries.append(
            EponymEntry(
                canonical=canonical,
                category=category,
                ambiguity_risk=risk,
                variants=tuple(variants),
                fr_triggers=tuple(fr_triggers),
                en_triggers=tuple(en_triggers),
                lookahead=tuple(lookahead),
                numeric_argument=bool(item.get("numeric_argument", False)),
                roman_argument=bool(item.get("roman_argument", False)),
                letter_argument=bool(item.get("letter_argument", False)),
                intrinsic_clinical=bool(item.get("intrinsic_clinical", False)),
            )
        )
    entries.sort(key=lambda entry: fold(entry.canonical))
    return entries


def _compute_sha256(version: str, entries: list[EponymEntry]) -> str:
    payload = {
        "version": version,
        "entries": [
            {
                "canonical": entry.canonical,
                "category": entry.category,
                "ambiguity_risk": entry.ambiguity_risk,
                "variants": list(entry.variants),
                "fr_triggers": list(entry.fr_triggers),
                "en_triggers": list(entry.en_triggers),
                "lookahead": list(entry.lookahead),
                "numeric_argument": entry.numeric_argument,
                "roman_argument": entry.roman_argument,
                "letter_argument": entry.letter_argument,
                "intrinsic_clinical": entry.intrinsic_clinical,
            }
            for entry in entries
        ],
    }
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def load_lexicon(overlay_path: str | Path | None = None) -> EponymLexicon:
    """Load the embedded lexicon, optionally merged with an establishment overlay."""

    base = _read_source(_LEXICON_PATH)
    version = str(base.get("version", "0.0.0"))
    defaults = base.get("defaults", {}) or {}
    raw_entries = list(base.get("entries", []))

    if overlay_path is not None:
        overlay = _read_source(Path(overlay_path))
        defaults = _merge_defaults(defaults, overlay.get("defaults", {}) or {})
        raw_entries = _merge_entries(raw_entries, list(overlay.get("entries", [])))
        version = str(overlay.get("version", version))

    entries = _build_entries(raw_entries, defaults)
    variant_index: dict[str, list[EponymEntry]] = {}
    for entry in entries:
        for variant in entry.variants:
            variant_index.setdefault(fold(variant), []).append(entry)
    frozen_index = {
        key: tuple(sorted(value, key=lambda item: len(item.canonical), reverse=True))
        for key, value in variant_index.items()
    }
    return EponymLexicon(
        version=version,
        entries=tuple(entries),
        variant_index=frozen_index,
        surface_folded=frozenset(frozen_index),
        sha256=_compute_sha256(version, entries),
    )


__all__ = [
    "EponymEntry",
    "EponymLexicon",
    "fold",
    "fold_with_offsets",
    "load_lexicon",
]
