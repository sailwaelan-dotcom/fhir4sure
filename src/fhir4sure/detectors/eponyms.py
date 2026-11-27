"""Layer 3: contextual FR/EN eponym detection (ADR-0004).

An eponym occurrence is only considered *clinical* when a syntactic trigger,
a possessive/lookahead noun, or a typed argument (Bristol 4, Fitzpatrick III,
Child-Pugh B) disambiguates it. The resolver uses that signal to arbitrate
surname/toponym collisions without ever relying on a static allowlist.
"""

from __future__ import annotations

import re

from fhir4sure.detectors.base import EponymHit
from fhir4sure.lexicon.loader import EponymEntry, EponymLexicon, fold, fold_with_offsets

_ARGUMENT_PATTERNS = {
    "numeric": re.compile(r"^\s*[:=]?\s*\d{1,3}(?![\d])"),
    "roman": re.compile(r"^\s*[:=]?\s*[IVX]{1,4}(?![\w])", re.IGNORECASE),
    "letter": re.compile(r"^\s*[:=]?\s*[A-C](?![\w])", re.IGNORECASE),
}

_POSSESSIVE_RE = re.compile(r"^\s*(?:['’]s?)?\s*")


def _variant_pattern(variant: str) -> re.Pattern[str]:
    parts = [re.escape(part) for part in fold(variant).strip().split()]
    return re.compile(r"(?<!\w)" + r"\s+".join(parts) + r"(?!\w)")


def _lookback_has_trigger(lookback: str, triggers: tuple[str, ...]) -> bool:
    stripped = lookback.rstrip()
    for trigger in triggers:
        folded_trigger = fold(trigger).strip()
        if not folded_trigger:
            continue
        if re.search(
            r"(?:^|(?<![a-zà-ÿ0-9-]))" + re.escape(folded_trigger) + r"$",
            stripped,
        ):
            return True
    return False


_LOOKAHEAD_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "has",
        "have",
        "had",
        "is",
        "was",
        "with",
        "for",
        "of",
        "un",
        "une",
        "le",
        "la",
        "les",
        "de",
        "du",
        "des",
        "est",
        "et",
        "ou",
        "presente",
        "evoque",
    }
)


def _lookahead_has_noun(after: str, nouns: tuple[str, ...]) -> bool:
    stripped = _POSSESSIVE_RE.sub("", after, count=1)
    for noun in nouns:
        folded_noun = fold(noun)
        match = re.match(
            r"^(?:([a-zà-ÿ-]+)\s+)?" + re.escape(folded_noun) + r"(?!\w)",
            stripped,
        )
        if match:
            modifier = match.group(1)
            if modifier is None or fold(modifier) not in _LOOKAHEAD_STOPWORDS:
                return True
    return False


def _argument_matches(entry: EponymEntry, after: str) -> bool:
    flags: list[str] = []
    if entry.numeric_argument:
        flags.append("numeric")
    if entry.roman_argument:
        flags.append("roman")
    if entry.letter_argument:
        flags.append("letter")
    return any(_ARGUMENT_PATTERNS[flag].match(after) for flag in flags)


def _entry_triggers(entry: EponymEntry, language: str) -> tuple[str, ...]:
    if language == "fr":
        return entry.fr_triggers
    if language == "en":
        return entry.en_triggers
    merged: list[str] = []
    seen: set[str] = set()
    for trigger in (*entry.fr_triggers, *entry.en_triggers):
        key = fold(trigger)
        if key not in seen:
            seen.add(key)
            merged.append(trigger)
    return tuple(merged)


def _context_score(
    entry: EponymEntry,
    variant: str,
    lookback: str,
    after: str,
    language: str,
) -> tuple[bool, float]:
    if entry.intrinsic_clinical and fold(variant) == fold(entry.canonical):
        return True, 0.9
    triggers = _entry_triggers(entry, language)
    if _lookback_has_trigger(lookback, triggers):
        if fold(lookback).rstrip().endswith(("bernard-", "claude bernard-")):
            return True, 0.97
        return True, 0.95
    if _lookahead_has_noun(after, entry.lookahead):
        return True, 0.93
    if variant and _argument_matches(entry, after):
        return True, 0.88
    if fold(variant) == "horner" and fold(lookback).rstrip().endswith("bernard-"):
        return True, 0.97
    return False, 0.4


def detect_eponyms(text: str, lexicon: EponymLexicon, language: str = "fr") -> list[EponymHit]:
    """Detect lexicon eponyms and annotate each occurrence with context."""

    if not text:
        return []
    folded_text, offset_map = fold_with_offsets(text)
    if not offset_map:
        return []
    hits: list[EponymHit] = []
    for entry in lexicon.entries:
        for variant in entry.variants:
            pattern = _variant_pattern(variant)
            for match in pattern.finditer(folded_text):
                f_start, f_end = match.start(), match.end()
                orig_start = offset_map[f_start][0]
                orig_end = offset_map[f_end - 1][1]
                lookback = folded_text[max(0, f_start - 56) : f_start]
                after = folded_text[f_end : f_end + 72]
                clinical, confidence = _context_score(
                    entry, folded_text[f_start:f_end], lookback, after, language
                )
                hits.append(
                    EponymHit(
                        start=orig_start,
                        end=orig_end,
                        canonical=entry.canonical,
                        category=entry.category,
                        ambiguity_risk=entry.ambiguity_risk,
                        matched_variant=text[orig_start:orig_end],
                        clinical_context=clinical,
                        confidence=confidence,
                    )
                )
    return _dedupe_hits(hits)


def _dedupe_hits(hits: list[EponymHit]) -> list[EponymHit]:
    """Keep the strongest, longest non-overlapping hit per surface region."""

    ordered = sorted(
        hits,
        key=lambda hit: (hit.start, -(hit.end - hit.start), hit.clinical_context, hit.confidence),
        reverse=False,
    )
    selected: list[EponymHit] = []
    for hit in ordered:
        overlapping = [
            existing
            for existing in selected
            if hit.start < existing.end and hit.end > existing.start
        ]
        if not overlapping:
            selected.append(hit)
            continue
        best = max(
            overlapping,
            key=lambda item: (
                item.clinical_context,
                item.end - item.start,
                item.confidence,
            ),
        )
        challenger = (hit.clinical_context, hit.end - hit.start, hit.confidence)
        incumbent = (best.clinical_context, best.end - best.start, best.confidence)
        if challenger > incumbent:
            selected.remove(best)
            selected.append(hit)
    return sorted(selected, key=lambda hit: (hit.start, hit.end))


def is_eponym_surface(value: str, lexicon: EponymLexicon) -> bool:
    """Return True when a surface form is a known eponym variant."""

    return fold(value) in lexicon.surface_folded
