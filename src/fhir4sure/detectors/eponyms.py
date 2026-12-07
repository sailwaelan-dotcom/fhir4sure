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

_SCORE_COPULA = (
    r"(?i:(?:"
    r"(?:est|était|etait|reste|demeure|coté|cote|cotée|cotee|"
    r"évalué|evalue|évaluée|evaluee|mesuré|mesure|mesurée|mesuree|"
    r"chiffré|chiffre|calculé|calcule|noté|note)"
    r"(?:[ \t]+(?:à|a|de|au))?"
    r"|"
    r"(?:is|was|remains?|scored|rated|measured|calculated|graded)"
    r"(?:[ \t]+(?:at|of|to))?"
    r")[ \t]+)"
)
_SCORE_CLASSIFIER = (
    r"(?i:(?:type|grade|stade|classe|class|score|stage|phototype)"
    r"(?:[ \t]+(?:de|of))?[ \t]+)"
)
_NON_SCORE_UNITS = (
    r"(?![ \t]+(?i:enfants?|ans?|jours?|mois|semaines?|heures?|fois|"
    r"kg|g|mg|cm|mm|km|m|euros?|"
    r"children|kids|years?|days?|months?|weeks?|hours?|times?)\b)"
)

_ARGUMENT_PATTERNS = {
    "numeric": re.compile(
        r"^[ \t]*(?:[:=][ \t]*|"
        + _SCORE_COPULA
        + r"(?:"
        + _SCORE_CLASSIFIER
        + r")?|"
        + _SCORE_CLASSIFIER
        + r"|(?i:à)[ \t]+)?\d{1,3}(?:[ \t]*/[ \t]*\d{1,3})?(?![\d])"
        + _NON_SCORE_UNITS,
    ),
    "roman": re.compile(
        r"^[ \t]*(?:[:=][ \t]*|"
        + _SCORE_COPULA
        + r"(?:"
        + _SCORE_CLASSIFIER
        + r")?|"
        + _SCORE_CLASSIFIER
        + r")?(?:IV|VI{0,3}|I{1,3}|IX|X)(?![\w])"
    ),
    "letter": re.compile(
        r"^[ \t]*(?:[:=][ \t]*|"
        + _SCORE_COPULA
        + r"(?:"
        + _SCORE_CLASSIFIER
        + r")?|"
        + _SCORE_CLASSIFIER
        + r")?[A-C](?![\w])"
    ),
}

_PRONOUN_I_FOLLOWERS_RE = re.compile(
    r"^(?:['’](?:m|ve|d|ll)\b|"
    r"[ \t]+(?:am|was|were|have|had|will|would|can|could|do|did|may|might|"
    r"must|shall|should|saw|see|seen|evaluated|examined|met|called|noted|"
    r"found|ordered|reviewed|spoke|asked|told|think|thought|believe|suspect|"
    r"recommend|prescribed|discussed|checked|observed|treated|admitted|"
    r"discharged|referred|feel|felt|know|knew|went|came|made|took|got|"
    r"need|want|reported|confirmed|started|stopped|gave|sent|wrote|read|"
    r"heard|left|kept|held|followed|assessed|diagnosed|managed|monitored)\b)",
    re.IGNORECASE,
)

_HONORIFIC_BEFORE_RE = re.compile(
    r"(?:^|[^\w])(?:(?-i:M\.|MM\.|Mr|Ms|Mrs|Pr|Prof)|"
    r"(?i:Mme\.?|Mmes\.?|Mlle\.?|Dr\.?|Dre\.?|Pr\.|Prof\.|Mr\.|Mrs\.|Ms\.|"
    r"Monsieur|Madame|Mademoiselle|Docteur|Professeur|Doctor|Professor|Mister))[ \t]+$"
)

_POSSESSIVE_RE = re.compile(r"^\s*(?:['’]s?)?\s*")
_EN_STANDALONE_POSSESSIVE_RE = re.compile(r"^['’]s(?![\w])")
_POSSESSIVE_NON_CLINICAL_AFTER_RE = re.compile(
    r"^[ \t]+(?:wife|husband|son|daughter|mother|father|brother|sister|family|"
    r"doctor|physician|nurse|chart|record|file|note|room|bed|case|home|house|"
    r"phone|address|email|car|office|appointment|visit|name|age|dob|id)\b",
    re.IGNORECASE,
)
_CLINICAL_POSSESSIVE_LOOKBACK_TRIGGERS = (
    "history of",
    "hx of",
    "diagnosed with",
    "diagnosis of",
    "suffers from",
    "suffering from",
    "treated for",
    "treatment for",
    "treatment of",
    "signs of",
    "symptoms of",
    "features of",
    "compatible with",
    "consistent with",
    "suggestive of",
    "suspected",
    "confirmed",
    "known",
    "severe",
    "mild",
    "moderate",
    "advanced",
    "early-onset",
    "late-onset",
    "idiopathic",
    "familial",
    "chronic",
    "acute",
    "antecedent de",
    "antecedents de",
)


def _variant_pattern(variant: str) -> re.Pattern[str]:
    parts = [re.escape(part) for part in fold(variant).strip().split()]
    return re.compile(r"(?<!\w)" + r"\s+".join(parts) + r"(?!\w)")


def _trigger_regex(folded_trigger: str) -> str:
    parts = folded_trigger.split()
    if len(parts) >= 2 and parts[-1] in {"de", "d'"}:
        head = re.escape(parts[0]) + ("" if parts[0].endswith("s") else "s?")
        rest = [re.escape(part) for part in parts[1:]]
        return r"\s+".join([head, *rest])
    return re.escape(folded_trigger)


def _lookback_has_trigger(lookback: str, triggers: tuple[str, ...]) -> bool:
    stripped = lookback.rstrip()
    for trigger in triggers:
        folded_trigger = fold(trigger).strip()
        if not folded_trigger:
            continue
        if re.search(
            r"(?:^|(?<![a-zà-ÿ0-9-]))" + _trigger_regex(folded_trigger) + r"$",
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


def _argument_matches(entry: EponymEntry, orig_after: str) -> bool:
    if entry.numeric_argument and _ARGUMENT_PATTERNS["numeric"].match(orig_after):
        return True
    if entry.roman_argument:
        roman_match = _ARGUMENT_PATTERNS["roman"].match(orig_after)
        if roman_match:
            token = roman_match.group(0).strip().lstrip(":=").strip()
            tail = orig_after[roman_match.end() :]
            return not (token == "I" and _PRONOUN_I_FOLLOWERS_RE.match(tail))
    return bool(entry.letter_argument and _ARGUMENT_PATTERNS["letter"].match(orig_after))


def _standalone_possessive_clinical(lookback: str, after: str) -> bool:
    match = _EN_STANDALONE_POSSESSIVE_RE.match(after)
    if not match:
        return False
    tail = after[match.end() :]
    if _POSSESSIVE_NON_CLINICAL_AFTER_RE.match(tail):
        return False
    return _lookback_has_trigger(lookback, _CLINICAL_POSSESSIVE_LOOKBACK_TRIGGERS)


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
    orig_lookback: str,
    orig_after: str,
    language: str,
) -> tuple[bool, float]:
    if entry.intrinsic_clinical and fold(variant) == fold(entry.canonical):
        return True, 0.9
    triggers = _entry_triggers(entry, language)
    if _lookback_has_trigger(lookback, triggers):
        if fold(lookback).rstrip().endswith(("bernard-", "claude bernard-")):
            return True, 0.97
        return True, 0.95
    if _HONORIFIC_BEFORE_RE.search(orig_lookback):
        return False, 0.4
    if _lookahead_has_noun(after, entry.lookahead):
        return True, 0.93
    if _standalone_possessive_clinical(lookback, after):
        return True, 0.91
    if variant and _argument_matches(entry, orig_after):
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
                orig_lookback = text[max(0, orig_start - 32) : orig_start]
                orig_after = text[orig_end : orig_end + 72]
                clinical, confidence = _context_score(
                    entry,
                    folded_text[f_start:f_end],
                    lookback,
                    after,
                    orig_lookback,
                    orig_after,
                    language,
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
