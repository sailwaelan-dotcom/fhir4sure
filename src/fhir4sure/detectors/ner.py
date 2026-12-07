"""Layer 4: pluggable local NER boundary (ADR-0004).

``NullNerDetector`` is the deterministic CI default. ``SpacyNerDetector`` is
the production adapter shipped in the optional ``.[ner]`` extra. Both return
kind-only span candidates; the resolver decides whether a candidate collides
with a preserved clinical eponym.
"""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any, Protocol

from fhir4sure.detectors.base import Kind, Role, SpanCandidate
from fhir4sure.lexicon.loader import fold

# Components excluded when loading spaCy pipelines for NER-only inference.
# Standard small/medium spaCy v3 pipelines give ``ner`` its own internal
# Tok2Vec encoder, so excluding these halves RSS memory and >2x speeds up
# inference with identical entity predictions. If a custom/transformer model's
# ``ner`` listens to an upstream ``tok2vec`` or ``transformer`` component, we
# automatically fall back to keeping that shared encoder.
_EXCLUDE_ALL: tuple[str, ...] = (
    "tok2vec",
    "tagger",
    "morphologizer",
    "parser",
    "senter",
    "attribute_ruler",
    "lemmatizer",
)
_EXCLUDE_KEEP_SHARED_ENCODER: tuple[str, ...] = (
    "tagger",
    "morphologizer",
    "parser",
    "senter",
    "attribute_ruler",
    "lemmatizer",
)

_ENTITY_KIND_MAP: dict[str, str] = {
    "PER": Kind.PATIENT.value,
    "PERSON": Kind.PATIENT.value,
    "ORG": Kind.ORGANIZATION.value,
    "LOC": Kind.LOCATION.value,
    "GPE": Kind.LOCATION.value,
}

# Lightweight deterministic FR/EN language cue sets for ``language="auto"``.
_FR_DIACRITICS_RE = re.compile(r"[éèêëàâçîïôùûüœæ]", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-zà-ÿ]+", re.IGNORECASE)

_FR_LANG_MARKERS = frozenset(
    {
        "le",
        "la",
        "les",
        "un",
        "une",
        "des",
        "du",
        "au",
        "aux",
        "de",
        "est",
        "sont",
        "etait",
        "ete",
        "avec",
        "pour",
        "par",
        "sur",
        "dans",
        "chez",
        "sans",
        "sous",
        "pas",
        "ne",
        "mais",
        "ou",
        "et",
        "ce",
        "cette",
        "ces",
        "son",
        "sa",
        "ses",
        "qui",
        "que",
        "dont",
        "vu",
        "vue",
        "revu",
        "suivi",
        "patiente",
        "maladie",
        "signe",
        "echelle",
        "phototype",
        "bilan",
        "motif",
        "examen",
        "traitement",
        "antecedents",
        "consultation",
        "age",
        "agee",
        "ans",
        "jour",
        "jours",
        "mois",
        "hier",
        "demain",
        "habite",
        "presente",
        "consulte",
        "souffre",
        "connue",
        "negatif",
        "positif",
    }
)
_EN_LANG_MARKERS = frozenset(
    {
        "the",
        "and",
        "is",
        "are",
        "was",
        "were",
        "has",
        "have",
        "had",
        "with",
        "for",
        "from",
        "by",
        "on",
        "in",
        "at",
        "to",
        "of",
        "this",
        "that",
        "his",
        "her",
        "their",
        "who",
        "which",
        "not",
        "no",
        "denies",
        "negative",
        "positive",
        "history",
        "disease",
        "sign",
        "scale",
        "admitted",
        "discharged",
        "presented",
        "presents",
        "seen",
        "yesterday",
        "today",
        "tomorrow",
        "lives",
        "born",
        "aged",
        "year",
        "years",
        "old",
        "chest",
        "pain",
        "fever",
        "allergy",
        "blood",
        "pressure",
    }
)

# Short clinical & administrative acronyms that spaCy news models routinely
# misclassify as ORG/LOC/PER. Never includes clinical eponyms (ADR-0004).
_CLINICAL_ACRONYM_TOKENS = frozenset(
    {
        # Vitals, labs, imaging, cardiology, routes
        "ta",
        "pa",
        "tas",
        "tad",
        "bp",
        "fc",
        "fr",
        "hr",
        "rr",
        "spo2",
        "sao2",
        "gcs",
        "fevg",
        "lvef",
        "crp",
        "vs",
        "inr",
        "tsh",
        "psa",
        "bnp",
        "nt-probnp",
        "hba1c",
        "dfg",
        "egfr",
        "nfs",
        "iono",
        "ecbu",
        "efr",
        "ett",
        "eto",
        "ecg",
        "eeg",
        "emg",
        "irm",
        "mri",
        "mr",
        "tdm",
        "ct",
        "tep",
        "pet",
        "rx",
        "pr",
        "qtc",
        "qt",
        "qrs",
        "hta",
        "bpco",
        "copd",
        "avc",
        "ait",
        "tia",
        "fa",
        "afib",
        "tvp",
        "dvt",
        "ep",
        "pe",
        "idm",
        "mi",
        "sca",
        "acs",
        "oap",
        "ira",
        "aki",
        "irc",
        "ckd",
        "dt1",
        "dt2",
        "t1dm",
        "t2dm",
        "did",
        "dnid",
        "vih",
        "hiv",
        "vhb",
        "hbv",
        "vhc",
        "hcv",
        "covid",
        "covid-19",
        "sars-cov-2",
        "imc",
        "bmi",
        "iv",
        "im",
        "sc",
        "po",
        "ms",
        "nyha",
        "meld",
        "asa",
        "oms",
        "who",
        "has",
        # Identifier field labels (never PII values themselves)
        "iban",
        "bic",
        "swift",
        "niss",
        "nrn",
        "nir",
        "ins",
        "inami",
        "riziv",
        "rpps",
        "finess",
        "nhs",
        "ssn",
        "mrn",
        "ipp",
        "iep",
        "dob",
        "ddn",
        "uid",
        "fhir",
        "hl7",
    }
)

# Curated clinical headings, FHIR boilerplate, negation words, anatomy terms,
# and lab analytes that spaCy news models misclassify as entities. Strictly
# excludes eponyms (handled contextually by Layer 3 + resolver) and human names.
_CLINICAL_NON_PII_FOLDED = _CLINICAL_ACRONYM_TOKENS | frozenset(
    {
        # Generic standalone org/role nouns (multi-word like "CHU Saint-Luc" still masked)
        "chu",
        "chru",
        "hopital",
        "hospital",
        "clinique",
        "clinic",
        "patient",
        "patiente",
        "medecin",
        "docteur",
        "doctor",
        "physician",
        "professeur",
        "professor",
        "infirmier",
        "infirmiere",
        "nurse",
        "practitioner",
        # Clinical / FHIR headings & administrative labels
        "motif",
        "antecedent",
        "antecedents",
        "traitement",
        "traitements",
        "examen",
        "examens",
        "diagnostic",
        "diagnostics",
        "diagnosis",
        "conclusion",
        "conclusions",
        "consultation",
        "observation",
        "impression",
        "bilan",
        "suivi",
        "histoire",
        "anamnese",
        "allergie",
        "allergies",
        "allergy",
        "ordonnance",
        "prescription",
        "biologie",
        "imagerie",
        "evolution",
        "recommandations",
        "posologie",
        "apport",
        "marche",
        "repos",
        "contact",
        "domicile",
        "adresse",
        "address",
        "telephone",
        "tel",
        "email",
        "mail",
        "fax",
        "note",
        "notes",
        "symptome",
        "symptomes",
        "clinical",
        "clinical note",
        "assessment",
        "plan",
        "history",
        "medication",
        "medications",
        "findings",
        "summary",
        "subjective",
        "objective",
        "procedure",
        "condition",
        "follow-up",
        "valeurs",
        "values",
        # Negations & status cues
        "denies",
        "denied",
        "negative",
        "positive",
        "negatif",
        "positif",
        "normal",
        "normale",
        "stable",
        "aucun",
        "aucune",
        "pas",
        # Anatomy & lab analytes frequently mistagged by fr/en news models
        "sinus",
        "brain",
        "cerveau",
        "coeur",
        "heart",
        "poumon",
        "lung",
        "foie",
        "liver",
        "rein",
        "kidney",
        "bilirubine",
        "bilirubin",
        "creatinine",
        "hemoglobine",
        "hemoglobin",
        "glycemie",
        "glycemia",
        "troponine",
        "troponin",
        "ferritine",
        "ferritin",
        "albumine",
        "albumin",
        "uree",
        "urea",
        "potassium",
        "sodium",
        "calcium",
        "magnesium",
        "phosphore",
        "cholesterol",
        "triglycerides",
        "transaminases",
        "leucocytes",
        "plaquettes",
        "platelets",
        "neutrophiles",
        "lymphocytes",
        "erythrocytes",
        "hematocrite",
        "hematocrit",
        "procalcitonine",
        "procalcitonin",
        "amylase",
        "lipase",
        "lactate",
        "lactates",
        "fibrinogene",
        "fibrinogen",
        "d-dimeres",
        "d-dimer",
        "diabete",
        "diabetes",
        "hypertension",
        "dyspnee",
        "dyspnea",
        "fievre",
        "fever",
        "douleur",
        "toux",
        "cephalees",
        "oedeme",
        "edema",
        "relapse",
        "paroxystique",
        "ischemique",
    }
)

# Modifiers commonly following a clinical acronym inside a false ORG/LOC span
# (e.g. "PR Normal", "MS Relapse", "FA paroxystique", "MR Brain").
_CLINICAL_MODIFIERS_FOLDED = frozenset(
    {
        "normal",
        "normale",
        "anormal",
        "anormale",
        "abnormal",
        "stable",
        "relapse",
        "brain",
        "spine",
        "chest",
        "abdomen",
        "pelvis",
        "cerebral",
        "cerebrale",
        "paroxystique",
        "paroxysmal",
        "chronique",
        "chronic",
        "aigu",
        "aigue",
        "acute",
        "ischemique",
        "ischemic",
        "negatif",
        "negative",
        "positif",
        "positive",
        "sinus",
        "rhythm",
        "rythme",
        "bilateral",
        "bilaterale",
        "gauche",
        "droite",
        "left",
        "right",
    }
)

# Trailing non-name words that spaCy sometimes absorbs at entity boundaries
# (e.g. "antoine fitzpatrick hier", "Sarah Connor yesterday", "Dupont TA").
_TRAILING_BOUNDARY_STOPWORDS = _CLINICAL_ACRONYM_TOKENS | frozenset(
    {
        "hier",
        "aujourd'hui",
        "demain",
        "yesterday",
        "today",
        "tomorrow",
        "stable",
        "normal",
        "normale",
        "negatif",
        "negative",
        "positif",
        "positive",
        "vu",
        "vue",
        "revu",
        "revue",
        "suivi",
        "suivie",
        "admis",
        "admise",
        "est",
        "a",
        "ont",
        "sont",
        "is",
        "was",
        "were",
        "has",
        "have",
        "had",
        "de",
        "du",
        "des",
        "et",
        "ou",
        "and",
        "or",
        "with",
        "avec",
        "pour",
        "for",
    }
)

# Lowercase tokens that are NOT surnames when following a single-token PER.
_NON_SURNAME_LOWERCASE_FOLDED = _CLINICAL_NON_PII_FOLDED | frozenset(
    {
        # FR verbs, auxiliaries, participles, pronouns, prepositions, adverbs, adj
        "a",
        "as",
        "ai",
        "ont",
        "avait",
        "avaient",
        "aura",
        "est",
        "es",
        "suis",
        "sont",
        "etait",
        "etaient",
        "ete",
        "sera",
        "soit",
        "va",
        "vais",
        "vont",
        "allait",
        "vient",
        "viennent",
        "venu",
        "venue",
        "fait",
        "font",
        "dit",
        "disent",
        "peut",
        "peuvent",
        "doit",
        "doivent",
        "veut",
        "veulent",
        "presente",
        "presentent",
        "presentait",
        "consulte",
        "consultent",
        "souffre",
        "souffrent",
        "rapporte",
        "rapportent",
        "decrit",
        "decrivent",
        "nie",
        "nient",
        "habite",
        "habitent",
        "reside",
        "resident",
        "vit",
        "vivent",
        "appelle",
        "tousse",
        "fume",
        "dort",
        "boit",
        "marche",
        "chute",
        "saigne",
        "vomit",
        "pleure",
        "respire",
        "mange",
        "parle",
        "travaille",
        "conduit",
        "boite",
        "tremble",
        "vu",
        "vue",
        "vus",
        "vues",
        "revu",
        "revue",
        "suivi",
        "suivie",
        "admis",
        "admise",
        "hospitalise",
        "hospitalisee",
        "ne",
        "nee",
        "age",
        "agee",
        "connu",
        "connue",
        "adresse",
        "adressee",
        "transfere",
        "transferee",
        "domicilie",
        "domiciliee",
        "documente",
        "documentee",
        "confirme",
        "confirmee",
        "explore",
        "exploree",
        "evoque",
        "evoquee",
        "suspecte",
        "suspectee",
        "elimine",
        "eliminee",
        "retrouve",
        "retrouvee",
        "note",
        "notee",
        "constate",
        "constatee",
        "febrile",
        "apyretique",
        "conscient",
        "consciente",
        "oriente",
        "orientee",
        "algique",
        "eupneique",
        "hier",
        "demain",
        "aujourd'hui",
        "ici",
        "la",
        "bien",
        "mal",
        "toujours",
        "encore",
        "aussi",
        "tres",
        "peu",
        "plus",
        "moins",
        "avec",
        "sans",
        "pour",
        "par",
        "dans",
        "sur",
        "sous",
        "chez",
        "vers",
        "depuis",
        "pendant",
        "avant",
        "apres",
        "entre",
        "contre",
        "et",
        "ou",
        "mais",
        "donc",
        "car",
        "ni",
        "que",
        "qui",
        "dont",
        "le",
        "les",
        "un",
        "une",
        "ce",
        "cet",
        "cette",
        "ces",
        "son",
        "sa",
        "ses",
        "mon",
        "ma",
        "mes",
        "se",
        "non",
        "oui",
        # EN verbs, auxiliaries, participles, prepositions, adverbs, adj
        "is",
        "are",
        "am",
        "was",
        "were",
        "be",
        "been",
        "being",
        "has",
        "have",
        "had",
        "did",
        "does",
        "do",
        "can",
        "could",
        "may",
        "might",
        "will",
        "would",
        "shall",
        "should",
        "must",
        "presents",
        "presented",
        "present",
        "reports",
        "reported",
        "complains",
        "complained",
        "admitted",
        "discharged",
        "seen",
        "called",
        "born",
        "aged",
        "lives",
        "lived",
        "resides",
        "resided",
        "died",
        "coughs",
        "coughed",
        "sleeps",
        "slept",
        "smokes",
        "smoked",
        "drinks",
        "walks",
        "falls",
        "fell",
        "works",
        "worked",
        "returned",
        "arrived",
        "left",
        "came",
        "went",
        "feels",
        "felt",
        "takes",
        "took",
        "taking",
        "evaluated",
        "referred",
        "transferred",
        "yesterday",
        "today",
        "tomorrow",
        "here",
        "there",
        "now",
        "then",
        "still",
        "also",
        "well",
        "fine",
        "with",
        "without",
        "for",
        "from",
        "by",
        "in",
        "on",
        "at",
        "to",
        "of",
        "into",
        "about",
        "after",
        "before",
        "since",
        "during",
        "under",
        "over",
        "between",
        "and",
        "or",
        "but",
        "nor",
        "so",
        "yet",
        "who",
        "whom",
        "whose",
        "that",
        "which",
        "the",
        "an",
        "this",
        "these",
        "those",
        "his",
        "her",
        "its",
        "their",
        "not",
        "no",
        "never",
        "very",
        "too",
        "only",
    }
)

# Predicate/clause boundary cues that validate a lowercase surname after a PER.
_POST_SURNAME_PREDICATE_FOLDED = frozenset(
    {
        "a",
        "as",
        "ont",
        "avait",
        "est",
        "sont",
        "etait",
        "presente",
        "consulte",
        "souffre",
        "rapporte",
        "decrit",
        "nie",
        "habite",
        "reside",
        "vit",
        "vu",
        "vue",
        "revu",
        "revue",
        "suivi",
        "suivie",
        "admis",
        "admise",
        "hospitalise",
        "hospitalisee",
        "ne",
        "nee",
        "age",
        "agee",
        "hier",
        "aujourd'hui",
        "demain",
        "ce",
        "et",
        "is",
        "are",
        "was",
        "were",
        "has",
        "have",
        "had",
        "presents",
        "presented",
        "reports",
        "reported",
        "denies",
        "denied",
        "admitted",
        "discharged",
        "seen",
        "called",
        "born",
        "aged",
        "lives",
        "resides",
        "yesterday",
        "today",
        "tomorrow",
        "and",
    }
)

# Medication dosage immediately following a single-token entity (deliberately
# excludes body-weight ``kg`` and ``%`` so e.g. "Kevin 75 kg" is still masked).
_DOSAGE_FOLLOW_RE = re.compile(
    r"^[ \t]+\d+(?:[.,]\d+)?[ \t]*"
    r"(?:mg|mcg|µg|μg|g|ml|cl|UI|IU|U|cp|comprimés?|gélules?|ampoules?|gouttes?|bouffées?)"
    r"(?:\s*/\s*(?:kg|j|jour|d|day|h|heure|hour|m2|m²|L))?(?!\w)",
    re.IGNORECASE,
)

_EMBEDDED_DOSAGE_RE = re.compile(
    r"(?<!\w)\d+(?:[.,]\d+)?[ \t]*"
    r"(?:mg|mcg|µg|μg|g|ml|cl|UI|IU|U|cp|comprimés?|gélules?|ampoules?|gouttes?|bouffées?)"
    r"(?:\s*/\s*(?:kg|j|jour|d|day|h|heure|hour|m2|m²|L))?(?!\w)",
    re.IGNORECASE,
)

_VITAL_RATIO_RE = re.compile(
    r"^(?:BP|TA|PA|TAS|TAD|FC|FR|HR|RR|SpO2|SaO2|GCS|FEVG|LVEF|CRP|INR|HbA1c|BMI|IMC|QTc|PR)"
    r"\s*[:=]?\s*\d",
    re.IGNORECASE,
)

_CLINICAL_PREFIX_RE = re.compile(
    r"^(?:syndrome|maladie|affection|triade|phénotype|phenotype|signe|manœuvre|manoeuvre|"
    r"réflexe|reflexe|test|point|épreuve|epreuve|score|échelle|echelle|index|"
    r"classification|phototype|procédure|procedure|intervention|opération|operation|"
    r"technique|montage|shunt|thyroïdite|thyroidite|lymphome|phénomène|phenomene|"
    r"paralysie|borréliose|borreliose|respiration|rythme|ganglion|fundoplicature|anse)"
    r"\s+(?:de\s+|d['’]|du\s+|des\s+)",
    re.IGNORECASE,
)

_LEADING_HONORIFIC_RE = re.compile(
    r"^(?:(Dr\.?|Dre\.?|Docteur|Pr\.?|Professeur|Doctor|Professor)|"
    r"(?:M\.|MM\.|Mme\.?|Mmes\.?|Mlle\.?|Monsieur|Madame|Mademoiselle|"
    r"Mr\.?|Mrs\.?|Ms\.?|Patient|Patiente))[ \t]+",
    re.IGNORECASE,
)

_MID_VERB_SPLIT_RE = re.compile(
    r"[ \t]+(?:est|sont|était|etait|présente|presente|souffre|consulte|habite|réside|reside|"
    r"has|have|had|is|are|was|were|presents|presented|denies|reports|lives)\b",
    re.IGNORECASE,
)

_LOWERCASE_SURNAME_RE = re.compile(
    r"^[ \t]+("
    r"(?:(?:de[ \t]+la|van[ \t]+der|de|du|des|van|von)[ \t]+)?"
    r"(?:[od]['’])?"
    r"[a-zà-ÿ]{3,28}(?:-[a-zà-ÿ]{2,20})?"
    r")(?!\w)"
)

_POST_SURNAME_NEXT_RE = re.compile(r"^(?:$|[.,;:!?)\]\r\n]|[ \t]+([a-zà-ÿ']+))", re.IGNORECASE)

_ALLCAPS_WORD_RE = re.compile(r"\b([A-ZÀ-Ý]{4,}(?:-[A-ZÀ-Ý]{2,})*)\b")
_TITLECASE_WORD_RE = re.compile(r"^[A-ZÀ-Ý][a-zà-ÿ'’-]{1,}$")


def detect_language(text: str, language: str = "auto") -> str:
    """Resolve ``fr``/``en`` deterministically, applying a fast cue heuristic for ``auto``."""

    normalized = (language or "fr").strip().lower()
    if normalized in {"fr", "en"}:
        return normalized
    if not text:
        return "fr"
    fr_score = 2 * len(_FR_DIACRITICS_RE.findall(text))
    en_score = 0
    for match in _WORD_RE.finditer(text):
        token = fold(match.group(0))
        if token in _FR_LANG_MARKERS:
            fr_score += 1
        if token in _EN_LANG_MARKERS:
            en_score += 1
    return "en" if en_score > fr_score else "fr"


def _normalize_allcaps_names(text: str) -> str | None:
    """Build a strictly length-preserving copy with ALL-CAPS name runs title-cased.

    Returns ``None`` when no eligible ALL-CAPS name token exists, avoiding any
    extra spaCy inference pass on normal mixed-case text.
    """

    matches = list(_ALLCAPS_WORD_RE.finditer(text))
    if not matches:
        return None

    chars = list(text)
    changed = False
    for idx, match in enumerate(matches):
        token = match.group(1)
        if fold(token) in _CLINICAL_NON_PII_FOLDED:
            continue
        is_hyphenated = "-" in token
        prev_adjacent = idx > 0 and text[matches[idx - 1].end() : match.start()].strip() == ""
        next_adjacent = (
            idx + 1 < len(matches) and text[match.end() : matches[idx + 1].start()].strip() == ""
        )
        # Check whether an adjacent TitleCase word sits next to this ALL-CAPS token
        # (e.g. "FITZPATRICK Antoine" or "Jean DUPONT").
        left_slice = text[max(0, match.start() - 32) : match.start()].rstrip(" \t")
        right_slice = text[match.end() : min(len(text), match.end() + 32)].lstrip(" \t")
        left_word = left_slice.rsplit(None, 1)[-1] if left_slice else ""
        right_word = right_slice.split(None, 1)[0].rstrip(".,;:!?)") if right_slice else ""
        near_title = bool(
            _TITLECASE_WORD_RE.match(left_word) or _TITLECASE_WORD_RE.match(right_word)
        )
        if not (is_hyphenated or prev_adjacent or next_adjacent or near_title):
            continue
        titled = token.title()
        if len(titled) != len(token):
            continue
        chars[match.start() : match.end()] = list(titled)
        changed = True
    return "".join(chars) if changed else None


def _is_clinical_false_positive(value: str, kind: str, text: str, start: int, end: int) -> bool:
    folded = fold(value).strip()
    if len(folded) < 2 or folded.isdigit():
        return True
    if folded in _CLINICAL_NON_PII_FOLDED:
        return True
    if _VITAL_RATIO_RE.match(value):
        return True
    if _EMBEDDED_DOSAGE_RE.search(value):
        return True
    if _CLINICAL_PREFIX_RE.match(value):
        return True

    tokens = [fold(tok) for tok in re.split(r"[\s]+", value.strip()) if tok]
    if not tokens:
        return True
    # Drop ORG/LOC spans composed of a clinical acronym + clinical modifier
    # (e.g. "PR Normal", "MS Relapse", "FA paroxystique", "MR Brain").
    if (
        kind in {Kind.ORGANIZATION.value, Kind.LOCATION.value}
        and len(tokens) == 2
        and tokens[0] in _CLINICAL_ACRONYM_TOKENS
        and tokens[1] in _CLINICAL_MODIFIERS_FOLDED
    ):
        return True
    # Drop single-token spans immediately followed by a drug dosage
    # (e.g. "Lévothyroxine 75 mcg/j", "Metformine 1000 mg", "Tahor 20 mg").
    return bool(len(tokens) == 1 and _DOSAGE_FOLLOW_RE.match(text[end:]))


def _clean_entity_span(text: str, start: int, end: int, kind: str) -> tuple[int, int, str] | None:
    """Trim punctuation, leading honorifics, mid-verbs, and trailing stopwords."""

    while start < end and text[start] in " \t\r\n([{\"'«":
        start += 1
    while end > start and text[end - 1] in " \t\r\n.,;:!?)]}\"'’»":
        end -= 1
    if start >= end:
        return None

    segment = text[start:end]
    if kind == Kind.PATIENT.value:
        hon = _LEADING_HONORIFIC_RE.match(segment)
        if hon:
            if hon.group(1) is not None:
                kind = Kind.PRACTITIONER.value
            start += hon.end()
            segment = text[start:end]
            if not segment:
                return None

        mid_verb = _MID_VERB_SPLIT_RE.search(segment)
        if mid_verb and mid_verb.start() > 0:
            end = start + mid_verb.start()
            segment = text[start:end].rstrip(" \t.,;:!?")
            end = start + len(segment)
            if start >= end:
                return None

    # Trim trailing temporal/status/clinical-acronym tokens from multi-token spans.
    while True:
        segment = text[start:end]
        parts = re.split(r"[ \t]+", segment)
        if len(parts) <= 1:
            break
        last = parts[-1]
        last_folded = fold(last)
        if last_folded in _TRAILING_BOUNDARY_STOPWORDS or (
            kind == Kind.PATIENT.value
            and last.islower()
            and last_folded in _NON_SURNAME_LOWERCASE_FOLDED
        ):
            new_end = end - len(last)
            while new_end > start and text[new_end - 1] in " \t.,;:!?":
                new_end -= 1
            if new_end <= start:
                return None
            end = new_end
        else:
            break

    return start, end, kind


def _maybe_extend_lowercase_surname(text: str, start: int, end: int, kind: str) -> int:
    """Extend a single-token PERSON span into an adjacent lowercase surname."""

    if kind != Kind.PATIENT.value:
        return end
    surface = text[start:end]
    if " " in surface or "\t" in surface:
        return end
    match = _LOWERCASE_SURNAME_RE.match(text[end:])
    if not match:
        return end
    candidate_surname = match.group(1)
    # Extract the final word (after any nobiliary particle like "de la" / "o'")
    tail_word = re.split(r"[ \t]+", candidate_surname)[-1]
    tail_root = re.sub(r"^[od]['’]", "", tail_word, flags=re.IGNORECASE)
    if fold(tail_word) in _NON_SURNAME_LOWERCASE_FOLDED or (
        tail_root != tail_word and fold(tail_root) in _NON_SURNAME_LOWERCASE_FOLDED
    ):
        return end
    after_pos = end + match.end(1)
    next_match = _POST_SURNAME_NEXT_RE.match(text[after_pos:])
    if not next_match:
        return end
    next_word = next_match.group(1)
    if next_word is not None and fold(next_word) not in _POST_SURNAME_PREDICATE_FOLDED:
        return end
    return after_pos


def _dedupe_candidates(candidates: list[SpanCandidate]) -> list[SpanCandidate]:
    """Keep the longest non-overlapping candidates in left-to-right order."""

    ordered = sorted(
        candidates,
        key=lambda item: (-(item.end - item.start), -item.confidence, item.start),
    )
    selected: list[SpanCandidate] = []
    for cand in ordered:
        if any(cand.start < other.end and cand.end > other.start for other in selected):
            continue
        selected.append(cand)
    return sorted(selected, key=lambda item: (item.start, item.end))


class NerDetector(Protocol):
    name: str

    def detect(self, text: str, language: str) -> list[SpanCandidate]: ...


class NullNerDetector:
    """No-op detector: zero ML dependencies, 100% deterministic in CI."""

    name = "null"

    def detect(self, text: str, language: str) -> list[SpanCandidate]:
        return []


class SpacyNerDetector:
    """Local spaCy NER adapter with clinical FP guards and thread-safe inference.

    Only person/organisation/location entities are mapped to PII candidates.
    The model stays entirely local; no text ever leaves the process before
    pseudonymization completes. Requires the optional ``.[ner]`` extra.
    """

    name = "spacy"

    def __init__(
        self,
        model: str = "fr_core_news_sm",
        model_en: str | None = None,
        *,
        eager: bool = False,
    ) -> None:
        try:
            import spacy
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise RuntimeError("SpacyNerDetector requires the optional '.[ner]' extra") from exc
        self._spacy = spacy
        resolved_en = self._resolve_en_model(model, model_en)
        self._models: dict[str, str] = {"fr": model, "en": resolved_en}
        self._validate_configured_models()
        self._loaded: dict[str, Any] = {}
        self._load_lock = threading.Lock()
        self._infer_locks: dict[str, threading.Lock] = {
            "fr": threading.Lock(),
            "en": threading.Lock(),
        }
        if eager:
            self.preload()

    @property
    def models(self) -> dict[str, str]:
        """Configured language-to-model mapping (zero-PII metadata)."""

        return dict(self._models)

    def _is_model_available(self, model_name: str) -> bool | None:
        is_package = getattr(getattr(self._spacy, "util", None), "is_package", None)
        if not callable(is_package):
            return None
        return bool(is_package(model_name)) or Path(model_name).exists()

    def _resolve_en_model(self, model_fr: str, model_en: str | None) -> str:
        if model_en:
            return model_en
        if model_fr.startswith("en_"):
            return model_fr
        if self._is_model_available("en_core_web_sm") is True:
            return "en_core_web_sm"
        return model_fr

    def _validate_configured_models(self) -> None:
        for model_name in dict.fromkeys(self._models.values()):
            available = self._is_model_available(model_name)
            if available is False:
                raise RuntimeError(f"spaCy model not installed: {model_name}")

    def _load_spacy_model(self, model_name: str) -> Any:
        try:
            nlp = self._spacy.load(model_name, exclude=list(_EXCLUDE_ALL))
        except TypeError:
            # Compatibility fallback for minimal test doubles using disable= only.
            return self._spacy.load(model_name, disable=["parser", "lemmatizer"])

        # If a custom/transformer pipeline's NER listens to an excluded shared
        # encoder (e.g. Tok2VecListener), reload while keeping that encoder.
        config = getattr(nlp, "config", None)
        if isinstance(config, dict):
            ner_cfg = config.get("components", {}).get("ner", {})
            tok2vec_cfg = ner_cfg.get("model", {}).get("tok2vec", {})
            arch = str(tok2vec_cfg.get("@architectures", ""))
            if "Listener" in arch:
                nlp = self._spacy.load(model_name, exclude=list(_EXCLUDE_KEEP_SHARED_ENCODER))
        return nlp

    def _pipeline(self, language: str) -> tuple[str, Any]:
        key = "en" if language == "en" else "fr"
        pipeline = self._loaded.get(key)
        if pipeline is not None:
            return key, pipeline
        with self._load_lock:
            pipeline = self._loaded.get(key)
            if pipeline is None:
                model_name = self._models[key]
                # Share the loaded pipeline object when FR and EN point to the same model.
                for other_key, other_model in self._models.items():
                    if other_model == model_name and other_key in self._loaded:
                        pipeline = self._loaded[other_key]
                        break
                if pipeline is None:
                    pipeline = self._load_spacy_model(model_name)
                self._loaded[key] = pipeline
        return key, pipeline

    def preload(self) -> None:
        """Eagerly load all configured spaCy pipelines into RAM."""

        for key in ("fr", "en"):
            self._pipeline(key)

    def _extract_candidates(
        self, original_text: str, infer_text: str, key: str, pipeline: Any
    ) -> list[SpanCandidate]:
        with self._infer_locks[key]:
            document = pipeline(infer_text)

        candidates: list[SpanCandidate] = []
        for entity in document.ents:
            kind = _ENTITY_KIND_MAP.get(entity.label_)
            if kind is None:
                continue
            cleaned = _clean_entity_span(original_text, entity.start_char, entity.end_char, kind)
            if cleaned is None:
                continue
            start, end, kind = cleaned
            end = _maybe_extend_lowercase_surname(original_text, start, end, kind)
            value = original_text[start:end]
            if _is_clinical_false_positive(value, kind, original_text, start, end):
                continue
            candidates.append(
                SpanCandidate(
                    start=start,
                    end=end,
                    role=Role.PII,
                    kind=kind,
                    value=value,
                    source="spacy_ner",
                    confidence=0.7,
                )
            )
        return candidates

    def detect(self, text: str, language: str) -> list[SpanCandidate]:
        if not text:
            return []
        resolved_lang = detect_language(text, language)
        key, pipeline = self._pipeline(resolved_lang)
        candidates = self._extract_candidates(text, text, key, pipeline)

        normalized = _normalize_allcaps_names(text)
        if normalized is not None:
            candidates.extend(self._extract_candidates(text, normalized, key, pipeline))

        return _dedupe_candidates(candidates)


def _env_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def load_ner_from_env(environ: dict[str, str] | None = None) -> NerDetector:
    """Instantiate the configured local NER backend from environment variables."""

    env = os.environ if environ is None else environ
    backend = env.get("FHIR4SURE_NER_BACKEND", "null").strip().lower()
    if backend in {"", "null", "none"}:
        return NullNerDetector()
    if backend == "spacy":
        model_fr = env.get("FHIR4SURE_SPACY_MODEL_FR", "fr_core_news_sm")
        model_en = env.get("FHIR4SURE_SPACY_MODEL_EN") or None
        eager = _env_truthy(env.get("FHIR4SURE_NER_PRELOAD"))
        return SpacyNerDetector(model=model_fr, model_en=model_en, eager=eager)
    raise ValueError(f"unsupported FHIR4SURE_NER_BACKEND: {backend}")


__all__ = [
    "NerDetector",
    "NullNerDetector",
    "SpacyNerDetector",
    "detect_language",
    "load_ner_from_env",
]
