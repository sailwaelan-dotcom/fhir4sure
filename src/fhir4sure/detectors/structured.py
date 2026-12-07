"""Layer 2: multi-jurisdiction deterministic detectors and clinical guard.

Everything here is local, deterministic and checksum-validated where a
jurisdiction defines a check digit. The clinical integrity guard produces
protected spans that shield ratios, scores, dosages, vitals and negations from
date/numeric shifting (ADR-0006 / hazard ``H-05``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from fhir4sure.detectors.base import DateHit, Kind, ProtectedSpan, Role, SpanCandidate

# --------------------------------------------------------------------------- ids


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def validate_inami(value: str) -> bool:
    """Validate a Belgian INAMI / RIZIV provider number (11 digits, mod 97 or mod 89)."""

    digits = _digits(value)
    if len(digits) != 11 or digits[0] == "0":
        return False
    base = int(digits[:6])
    check = int(digits[6:8])
    for modulus in (97, 89):
        mod_val = base % modulus
        expected = modulus if mod_val == 0 else modulus - mod_val
        if check == expected:
            return True
    return False


def validate_rpps(value: str) -> bool:
    """Validate a French RPPS healthcare professional ID (11 digits, starts with 10, Luhn)."""

    digits = _digits(value)
    return len(digits) == 11 and digits.startswith("10") and _luhn_valid(digits)


def validate_finess(value: str) -> bool:
    """Validate a French FINESS facility ID (9 chars, valid dept incl. 2A/2B, Luhn)."""

    cleaned = re.sub(r"[\s.-]", "", value).upper()
    if len(cleaned) != 9:
        return False
    dept = cleaned[:2]
    if dept in {"2A", "2B"}:
        numeric = ("21" if dept == "2A" else "22") + cleaned[2:]
        return numeric.isdigit() and _luhn_valid(numeric)
    if not (cleaned.isdigit() and ((1 <= int(dept) <= 95) or dept in {"97", "98"})):
        return False
    return _luhn_valid(cleaned)


def validate_niss(value: str) -> bool:
    """Validate a Belgian NISS / NRN (11 digits, mod 97, pre-2000 or 2000+)."""

    digits = _digits(value)
    if len(digits) != 11:
        return False
    base_str = digits[:9]
    check = int(digits[9:])
    if not 1 <= check <= 97:
        return False
    pre_2000 = (97 - (int(base_str) % 97)) == check
    post_2000 = (97 - (int("2" + base_str) % 97)) == check
    return pre_2000 or post_2000


def validate_nir(value: str) -> bool:
    """Validate a French NIR / INS key (mod 97, including Corsica 2A/2B)."""

    cleaned = re.sub(r"[\s.-]", "", value).upper()
    if len(cleaned) != 15:
        return False
    body = cleaned[:13]
    key = cleaned[13:]
    if not key.isdigit() or body[0] not in "123478":
        return False
    if body[5:7] in {"2A", "2B"}:
        department = "19" if body[5:7] == "2A" else "18"
        body = body[:5] + department + body[7:]
    if not body.isdigit():
        return False
    expected = 97 - (int(body) % 97)
    return int(key) == expected


def validate_nhs(value: str) -> bool:
    """Validate a UK NHS number (mod 11 check digit)."""

    digits = _digits(value)
    if len(digits) != 10 or digits[0] == "0":
        return False
    total = sum(
        int(digit) * weight for digit, weight in zip(digits[:9], range(10, 1, -1), strict=True)
    )
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return int(digits[9]) == check


def validate_ssn(value: str) -> bool:
    """Validate US SSN structural rules (area/group/serial)."""

    cleaned = value.strip()
    match = re.fullmatch(r"(?:\d{3}[ \t-]\d{2}[ \t-]\d{4}|\d{9})", cleaned)
    if not match:
        return False
    digits = _digits(cleaned)
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:])
    if area == 0 or area == 666 or area >= 900:
        return False
    return not (group == 0 or serial == 0)


_IBAN_LENGTHS = {
    "BE": 16,
    "FR": 27,
    "GB": 22,
    "NL": 18,
    "DE": 22,
    "LU": 20,
    "CH": 21,
    "IT": 27,
    "ES": 24,
}


def validate_iban(value: str) -> bool:
    """Validate an IBAN with the ISO 13616 mod-97 rule."""

    compact = re.sub(r"[\s-]+", "", value).upper()
    if not 15 <= len(compact) <= 34:
        return False
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    country = compact[:2]
    expected_length = _IBAN_LENGTHS.get(country)
    if expected_length is not None and len(compact) != expected_length:
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(char, 36)) for char in rearranged)
    return int(numeric) % 97 == 1


# ----------------------------------------------------------------------- patterns

_ID_CANDIDATE_RE = re.compile(r"(?<![\d+])(?:\d(?:[ \t]?-[ \t]?|[. \t])?){8,14}\d(?![\d])")
_INAMI_CONTEXT_RE = re.compile(
    r"(?i)\b(?:INAMI|RIZIV)(?:[ \t]*(?:n°|no\.?|#))?[ \t]*[:#-]?[ \t]*([1-9][\d. \t-]{9,15}\d)\b"
)
_INAMI_DASHED_RE = re.compile(r"(?<!\d)([1-9]-\d{5}-\d{2}-\d{3})(?!\d)")
_RPPS_CONTEXT_RE = re.compile(
    r"(?i)\bRPPS(?:[ \t]*(?:n°|no\.?|#))?[ \t]*[:#-]?[ \t]*(10[\d. \t-]{8,14}\d)\b"
)
_FINESS_CONTEXT_RE = re.compile(
    r"(?i)\bFINESS(?:\s+(?:EJ|ET|géographique|juridique))?\s*[:#n°.\s-]*"
    r"((?:\d{2}|2[ABab])[\s.-]?\d{3}[\s.-]?\d{4}|(?:\d{2}|2[ABab])\d{7})\b"
)
_NIR_CORSICA_RE = re.compile(
    r"(?<![\dA-Za-z+])[123478][. \t-]?\d{2}[. \t-]?\d{2}[. \t-]?2[ABab]"
    r"[. \t-]?\d{3}[. \t-]?\d{3}[. \t-]?\d{2}(?![\dA-Za-z])"
)
_SSN_RE = re.compile(r"(?<![\d])\d{3}-\d{2}-\d{4}(?![\d])")
_SSN_CONTEXT_RE = re.compile(
    r"(?i)\b(?:SSN|social[ \t]+security(?:[ \t]+(?:number|no\.?|#))?)"
    r"(?:[ \t]*(?:n°|no\.?|#))?[ \t]*[:#-]?[ \t]*(\d{3}[ \t-]?\d{2}[ \t-]?\d{4})\b"
)
_IBAN_RE = re.compile(
    r"(?<![\w])[A-Z]{2}\d{2}(?:[ \t-]?[A-Z0-9]{4}){2,7}(?:[ \t-]?[A-Z0-9]{1,4})?(?![\w])",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(r"(?<![\w+])(?:\+|00)?(?:\(\d{1,4}\)|\d)(?:[\d \t()./-]{6,18})\d(?![\w])")
_US_PHONE_RE = re.compile(
    r"(?<![\d])(?:\+?1[ \t.-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ \t.-][2-9]\d{2}[ \t.-]\d{4}(?![\d])"
)
_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,24}(?![\w-])",
    re.IGNORECASE,
)
_FR_ADDRESS_RE = re.compile(
    r"(?i)\b\d{1,4}(?:[ \t]*(?:bis|ter|quater)|[A-Za-z])?(?:[ \t]*,)?[ \t]+"
    r"(?:rue|avenue|av\.?|boulevard|bd\.?|blvd\.?|chaussée|chaussee|place|"
    r"impasse|chemin|allée|allee|square|cours|quai|passage|route)[ \t]+"
    r"(?:(?:de|du|des|la|le|les|d['’]|l['’]|au|aux|saint|sainte|st\.?|ste\.?)[ \t]+)*"
    r"[A-Za-zÀ-ÿ0-9'’-]+(?:[ \t]+[A-Za-zÀ-ÿ0-9'’-]+){0,4}"
    r"(?:,[ \t]*\d{4,5}[ \t]+[A-ZÀ-Ý][A-Za-zÀ-ÿ'’-]+(?:[ \t]+[A-ZÀ-Ý][A-Za-zÀ-ÿ'’-]+)?)?"
)
_EN_ADDRESS_RE = re.compile(
    r"\b\d{1,5}[A-Za-z]?(?:[ \t]*,)?[ \t]+"
    r"(?:[A-Z0-9][A-Za-z0-9'’-]*[ \t]+){1,3}"
    r"(?:Street|St\.|Road|Rd\.|Avenue|Ave\.|Boulevard|Blvd\.|"
    r"Lane|Ln\.|Drive|Court|Ct\.|Way|Place|Pl\.)"
    r"(?:,[ \t]*(?:[A-Z][A-Za-z'’-]+(?:[ \t]+[A-Z][A-Za-z'’-]+)?"
    r"(?:,[ \t]*[A-Z]{2})?[ \t]*\d{5}(?:-\d{4})?|"
    r"\d{4,5}[ \t]+[A-Z][A-Za-z'’-]+))?"
)
_ADDRESS_TAIL_STOPWORDS = frozenset(
    {
        "et",
        "ou",
        "pour",
        "avec",
        "sans",
        "est",
        "a",
        "dans",
        "qui",
        "mais",
        "où",
        "chez",
        "par",
        "tél",
        "tel",
        "email",
        "mail",
        "iban",
        "niss",
        "nir",
        "syndrome",
        "maladie",
        "score",
        "signe",
        "ta",
        "pa",
        "spo2",
        "gcs",
        "fc",
        "fr",
    }
)

_HONORIFIC_TRIGGER_RE = re.compile(
    r"(?<![\w])(?P<title>"
    r"(?-i:M\.|MM\.|Mr|Ms|Mrs|Pr|Prof)|"
    r"(?i:Mme\.?|Mmes\.?|Mlle\.?|Dr\.?|Dre\.?|Pr\.|Prof\.|Mr\.|Mrs\.|(?-i:Ms\.|MS\.)|"
    r"Monsieur|Madame|Mademoiselle|Docteur|Professeur|Doctor|Professor|Mister))"
    r"[ \t]+"
)
_PATIENT_LABEL_TRIGGER_RE = re.compile(
    r"(?<![\w])(?P<title>(?i:Patiente?))(?P<sep>[ \t]*:[ \t]*|[ \t]+)"
)
_HONORIFIC_BEFORE_PROTECTED_RE = re.compile(
    r"(?:^|[^\w])(?:(?-i:M\.|MM\.|Mr|Ms|Mrs|Pr|Prof)|"
    r"(?i:Mme\.?|Mmes\.?|Mlle\.?|Dr\.?|Dre\.?|Pr\.|Prof\.|Mr\.|Mrs\.|(?-i:Ms\.|MS\.)|"
    r"Monsieur|Madame|Mademoiselle|Docteur|Professeur|Doctor|Professor|Mister))[ \t]+$"
)
_NAME_PARTICLE_PREFIX_RE = re.compile(
    r"^(?i:(?:de[ \t]+la|de[ \t]+l['’]|van[ \t]+der|van[ \t]+den|"
    r"de|du|des|van|von|da|di|del|della)[ \t]+|"
    r"d['’](?:[ \t]+)?)"
)
_NAME_TOKEN_RE = re.compile(r"^[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ'’-]*")
_NAME_INITIAL_RE = re.compile(r"^[A-ZÀ-Ý]\.")

_PRACTITIONER_TITLES = frozenset(
    {"dr", "dre", "pr", "prof", "doctor", "professor", "docteur", "professeur"}
)

_CLINICAL_ACRONYMS = frozenset(
    {
        "ECG",
        "EKG",
        "IRM",
        "MRI",
        "TDM",
        "CT",
        "PET",
        "TEP",
        "EEG",
        "EMG",
        "TA",
        "PA",
        "TAS",
        "TAD",
        "FC",
        "FR",
        "SpO2",
        "SaO2",
        "GCS",
        "CRP",
        "VS",
        "INR",
        "NFS",
        "TSH",
        "T3",
        "T4",
        "HbA1c",
        "FEVG",
        "LVEF",
        "BPCO",
        "COPD",
        "HTA",
        "HTN",
        "AVC",
        "CVA",
        "AIT",
        "TIA",
        "IDM",
        "STEMI",
        "NSTEMI",
        "EP",
        "TVP",
        "DVT",
        "VIH",
        "HIV",
        "VHB",
        "VHC",
        "HBV",
        "HCV",
        "COVID",
        "COVID-19",
        "SARS",
        "IMC",
        "BMI",
        "ASA",
        "NYHA",
        "MELD",
        "DNID",
        "DID",
        "INS",
        "NISS",
        "NIR",
        "RPPS",
        "INAMI",
        "RIZIV",
        "FINESS",
        "NHS",
        "SSN",
        "IBAN",
        "DOB",
        "IV",
        "IM",
        "SC",
        "PO",
        "PR",
        "QT",
        "QTc",
        "QRS",
        "ST",
        "BAV",
        "FA",
        "AF",
        "TV",
        "FV",
        "ACR",
        "OAP",
        "SDRA",
        "ARDS",
        "IRA",
        "IRC",
        "CKD",
        "AKI",
        "DFG",
        "GFR",
        "eGFR",
        "ALAT",
        "ASAT",
        "ALT",
        "AST",
        "GGT",
        "PAL",
        "ALP",
        "LDH",
        "CPK",
        "BNP",
        "PSA",
        "CEA",
        "PCR",
        "ABG",
        "GDS",
        "ECBU",
        "LCR",
        "CSF",
        "PL",
        "LP",
        "ETT",
        "ETO",
        "TTE",
        "TEE",
        "VNI",
        "NIV",
        "ICU",
        "USIC",
        "SAMU",
        "SMUR",
        "SAU",
        "CHU",
        "CHR",
        "APHP",
        "EHPAD",
        "SSR",
        "HAD",
        "CPAM",
        "ALD",
        "MR",
        "MS",
        "MRS",
    }
)

_NAME_STOPWORDS = frozenset(
    {
        # French function words, auxiliaries, common verbs & clinical adjectives/participles
        "a",
        "à",
        "ai",
        "as",
        "au",
        "aux",
        "avec",
        "est",
        "et",
        "ou",
        "où",
        "un",
        "une",
        "le",
        "la",
        "les",
        "de",
        "du",
        "des",
        "en",
        "ne",
        "ni",
        "or",
        "car",
        "donc",
        "mais",
        "par",
        "pas",
        "pour",
        "sans",
        "sous",
        "sur",
        "vers",
        "chez",
        "dans",
        "entre",
        "qui",
        "que",
        "quoi",
        "dont",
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
        "ton",
        "ta",
        "tes",
        "notre",
        "votre",
        "leur",
        "leurs",
        "il",
        "elle",
        "ils",
        "elles",
        "on",
        "nous",
        "vous",
        "je",
        "tu",
        "se",
        "me",
        "te",
        "lui",
        "y",
        "très",
        "tres",
        "bien",
        "mal",
        "peu",
        "plus",
        "moins",
        "déjà",
        "deja",
        "toujours",
        "encore",
        "jamais",
        "ici",
        "là",
        "hier",
        "demain",
        "aujourd'hui",
        "depuis",
        "pendant",
        "avant",
        "après",
        "apres",
        "suite",
        "selon",
        "sont",
        "ont",
        "était",
        "etait",
        "étaient",
        "etaient",
        "avait",
        "avaient",
        "sera",
        "serait",
        "aura",
        "aurait",
        "va",
        "vont",
        "allait",
        "ira",
        "fait",
        "font",
        "fera",
        "dit",
        "disent",
        "peut",
        "doit",
        "veut",
        "sait",
        "croit",
        "pense",
        "sent",
        "ressent",
        "éprouve",
        "eprouve",
        "présente",
        "presente",
        "présentait",
        "presentait",
        "consulte",
        "consultait",
        "souffre",
        "rapporte",
        "signale",
        "décrit",
        "decrit",
        "accuse",
        "allègue",
        "allegue",
        "nie",
        "évoque",
        "evoque",
        "demande",
        "confirme",
        "suspecte",
        "prescrit",
        "recommande",
        "propose",
        "conseille",
        "oriente",
        "adresse",
        "envoie",
        "revoit",
        "voit",
        "suit",
        "prend",
        "reçoit",
        "recoit",
        "porte",
        "vient",
        "revient",
        "reviendra",
        "viendra",
        "arrive",
        "part",
        "sort",
        "reste",
        "semble",
        "paraît",
        "parait",
        "devient",
        "demeure",
        "note",
        "constate",
        "observe",
        "mesure",
        "indique",
        "mentionne",
        "précise",
        "precise",
        "explique",
        "rappelle",
        "refuse",
        "accepte",
        "tolère",
        "tolere",
        "supporte",
        "reprend",
        "arrête",
        "arrete",
        "poursuit",
        "continue",
        "débute",
        "debute",
        "commence",
        "termine",
        "finit",
        "tousse",
        "fume",
        "marche",
        "dort",
        "boit",
        "saigne",
        "vomit",
        "travaille",
        "chute",
        "tremble",
        "respire",
        "mange",
        "parle",
        "pleure",
        "appelle",
        "téléphone",
        "telephone",
        "écrit",
        "ecrit",
        "habite",
        "réside",
        "reside",
        "vit",
        "vive",
        "boite",
        "claudique",
        "suffoque",
        "étouffe",
        "etouffe",
        "transpire",
        "sue",
        "frissonne",
        "délire",
        "delire",
        "convulse",
        "décompense",
        "decompense",
        "cicatrise",
        "évolue",
        "evolue",
        "récupère",
        "recupere",
        "guérit",
        "guerit",
        "décède",
        "decede",
        "meurt",
        "perd",
        "gagne",
        "baisse",
        "monte",
        "augmente",
        "diminue",
        "né",
        "née",
        "nee",
        "âgé",
        "âgée",
        "age",
        "agee",
        "vu",
        "vue",
        "revu",
        "revue",
        "suivi",
        "suivie",
        "admis",
        "admise",
        "hospitalisé",
        "hospitalisée",
        "hospitalise",
        "hospitalisee",
        "adressé",
        "adressée",
        "adressee",
        "orienté",
        "orientée",
        "orientee",
        "envoyé",
        "envoyée",
        "envoye",
        "envoyee",
        "traité",
        "traitée",
        "traite",
        "traitee",
        "opéré",
        "opérée",
        "opere",
        "operee",
        "connu",
        "connue",
        "identifié",
        "identifiée",
        "identifie",
        "identifiee",
        "accompagné",
        "accompagnée",
        "accompagne",
        "accompagnee",
        "domicilié",
        "domiciliée",
        "domicilie",
        "domiciliee",
        "décédé",
        "décédée",
        "decedee",
        "stable",
        "instable",
        "calme",
        "agité",
        "agitée",
        "lucide",
        "confus",
        "confuse",
        "conscient",
        "consciente",
        "inconscient",
        "inconsciente",
        "fébrile",
        "febrile",
        "afébrile",
        "afebrile",
        "algique",
        "analgique",
        "eupnéique",
        "eupneique",
        "dyspnéique",
        "dyspneique",
        "normotendu",
        "normotendue",
        "hypertendu",
        "hypertendue",
        "hypotendu",
        "hypotendue",
        "tachycarde",
        "bradycarde",
        "allergique",
        "diabétique",
        "diabetique",
        "tabagique",
        "asymptomatique",
        "symptomatique",
        "normal",
        "normale",
        "positif",
        "positive",
        "négatif",
        "négative",
        "negatif",
        "negative",
        "aucun",
        "aucune",
        "homme",
        "femme",
        "enfant",
        "adulte",
        "patient",
        "patiente",
        "syndrome",
        "maladie",
        "signe",
        "score",
        "échelle",
        "echelle",
        "phototype",
        "bilan",
        "examen",
        "consultation",
        "diagnostic",
        "traitement",
        "antécédent",
        "antecedent",
        "motif",
        "conclusion",
        "douleur",
        "fièvre",
        "fievre",
        "toux",
        "dyspnée",
        "dyspnee",
        "tension",
        "service",
        "hôpital",
        "hopital",
        "clinique",
        "urgences",
        "retour",
        "garde",
        "passage",
        "nuit",
        "jour",
        # English function words, auxiliaries, verbs & clinical adjectives
        "an",
        "the",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "being",
        "has",
        "have",
        "had",
        "do",
        "does",
        "did",
        "will",
        "would",
        "can",
        "could",
        "may",
        "might",
        "must",
        "shall",
        "should",
        "and",
        "but",
        "nor",
        "for",
        "yet",
        "so",
        "in",
        "at",
        "to",
        "of",
        "from",
        "by",
        "with",
        "without",
        "into",
        "onto",
        "over",
        "under",
        "about",
        "after",
        "before",
        "since",
        "until",
        "during",
        "not",
        "no",
        "none",
        "never",
        "always",
        "very",
        "well",
        "here",
        "there",
        "now",
        "today",
        "yesterday",
        "tomorrow",
        "he",
        "she",
        "it",
        "they",
        "we",
        "you",
        "i",
        "him",
        "her",
        "them",
        "us",
        "his",
        "its",
        "their",
        "our",
        "your",
        "my",
        "this",
        "that",
        "these",
        "those",
        "who",
        "whom",
        "whose",
        "which",
        "where",
        "when",
        "while",
        "presents",
        "presented",
        "presenting",
        "reports",
        "reported",
        "denies",
        "denied",
        "complains",
        "complained",
        "states",
        "stated",
        "notes",
        "noted",
        "shows",
        "showed",
        "feels",
        "felt",
        "takes",
        "took",
        "smokes",
        "drinks",
        "lives",
        "lived",
        "works",
        "worked",
        "came",
        "comes",
        "went",
        "goes",
        "saw",
        "seen",
        "met",
        "called",
        "visited",
        "underwent",
        "received",
        "started",
        "stopped",
        "continued",
        "refused",
        "tolerated",
        "developed",
        "experienced",
        "suffered",
        "suffers",
        "evaluated",
        "examined",
        "assessed",
        "diagnosed",
        "treated",
        "admitted",
        "discharged",
        "referred",
        "transferred",
        "prescribed",
        "ordered",
        "recommended",
        "confirmed",
        "suspected",
        "born",
        "aged",
        "male",
        "female",
        "man",
        "woman",
        "child",
        "infant",
        "alert",
        "oriented",
        "history",
        "summary",
        "name",
        "info",
        "demographics",
        "assessment",
        "plan",
        "education",
        "consent",
        "status",
        "record",
        "chart",
        "file",
        "data",
        "unknown",
        "anonymous",
        "brain",
        "relapse",
        "sinus",
        "rhythm",
        "chest",
        "pain",
        "fever",
        "cough",
        "allergy",
        "disease",
        "scale",
        "sign",
        "hospital",
        "clinic",
        "enceinte",
        "pregnant",
        "fatigué",
        "fatiguée",
        "fatigue",
        "fatiguee",
        "asthénique",
        "asthenique",
        "diabetic",
        "allergic",
        "hypertensive",
        "asthmatic",
        "anemic",
        "anémique",
        "anemique",
        "dyspneic",
        "tachycardic",
        "bradycardic",
        "cyanotic",
        "cyanosé",
        "cyanose",
        "ictérique",
        "icterique",
        "jaundiced",
        "confused",
        "lethargic",
        "léthargique",
        "comatose",
        "comateux",
        "comateuse",
        "intubé",
        "intubée",
        "intubated",
        "sedated",
        "sédaté",
        "sédatée",
        "conscious",
        "unconscious",
        "deceased",
        "expired",
        "nauséeux",
        "nauséeuse",
        "vertigineux",
        "douloureux",
        "douloureuse",
        "gravide",
        "parturiente",
        "accouchée",
        "allaitante",
        "lundi",
        "mardi",
        "mercredi",
        "jeudi",
        "vendredi",
        "samedi",
        "dimanche",
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
        "janvier",
        "février",
        "fevrier",
        "mars",
        "avril",
        "mai",
        "juin",
        "juillet",
        "août",
        "aout",
        "septembre",
        "octobre",
        "novembre",
        "décembre",
        "decembre",
        "january",
        "february",
        "march",
        "april",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
        "présent",
        "présents",
        "présentes",
        "present",
        "absent",
        "absente",
        "absents",
        "absentes",
        "sorti",
        "sortie",
        "sortis",
        "sorties",
        "guéri",
        "guérie",
        "guéris",
        "guéries",
        "gueri",
        "guerie",
        "seul",
        "seule",
        "seuls",
        "seules",
        "joignable",
        "injoignable",
        "contacté",
        "contactée",
        "contacte",
        "consulté",
        "consultée",
        "transféré",
        "transférée",
        "transfere",
        "stabilisé",
        "stabilisée",
        "stabilise",
        "vacciné",
        "vaccinée",
        "vaccine",
        "prévenu",
        "prévenue",
        "prevenu",
        "informé",
        "informée",
        "informe",
        "rassuré",
        "rassurée",
        "examiné",
        "examinée",
        "extubé",
        "extubée",
        "perfusé",
        "perfusée",
        "vivant",
        "vivante",
        "notified",
        "informed",
        "contacted",
        "consulted",
        "improved",
        "worsened",
        "stabilized",
        "recovered",
        "recovering",
        "resting",
        "bleeding",
        "sleeping",
        "breathing",
        "coughing",
        "vomiting",
        "eating",
        "drinking",
        "walking",
        "talking",
        "crying",
        "sweating",
        "shaking",
        "seizing",
        "deteriorating",
        "improving",
        "pending",
        "waiting",
        "alone",
        "reachable",
        "unreachable",
        "available",
        "unavailable",
        "ready",
        "better",
        "worse",
        "alive",
        "dead",
        "cleared",
        "released",
        "vaccinated",
        "extubated",
    }
)

_PARTICLE_NON_NAME_HEADS = frozenset(
    {
        "retour",
        "garde",
        "nuit",
        "jour",
        "passage",
        "nouveau",
        "plus",
        "même",
        "meme",
        "suite",
        "facto",
        "service",
        "médecine",
        "medecine",
        "chirurgie",
        "cardiologie",
        "pédiatrie",
        "pediatrie",
        "neurologie",
        "dermatologie",
        "radiologie",
        "pneumologie",
        "urgences",
        "soins",
        "suivi",
        "hôpital",
        "hopital",
        "clinique",
        "patient",
        "patiente",
        "chu",
        "chr",
        "salle",
        "chambre",
        "lit",
        "bilan",
        "contrôle",
        "controle",
        "consultation",
        "sortie",
        "entrée",
        "entree",
        "liaison",
        "référence",
        "reference",
    }
)

_LOWERCASE_SURNAME_FOLLOW_RE = re.compile(
    r"^(?:,[ \t]+(?:n[eé](?:\(e\)|e)?|âg[ée](?:\(e\)|e)?|ag[ée](?:\(e\)|e)?|"
    r"born|aged|NISS|NIR|TA|SpO2|GCS|\d{1,3}[ \t]+ans)\b|"
    r"[ \t]+(?:"
    r"est|a|va|sont|ont|était|etait|avait|sera|aura|se|s['’]|ne|n['’]|"
    r"présente|presente|consulte|vient|revient|souffre|rapporte|décrit|decrit|"
    r"signale|évoque|evoque|demande|confirme|suspecte|prescrit|recommande|"
    r"habite|réside|reside|vit|n[eé](?:\(e\)|e)?|âg[ée](?:\(e\)|e)?|ag[ée](?:\(e\)|e)?|"
    r"vu|vue|revu|revue|suivi|suivie|admis|admise|"
    r"hospitalisé|hospitalisée|hospitalise|hospitalisee|"
    r"adressé|adressée|traité|traitée|opéré|opérée|"
    r"is|are|was|were|has|have|had|will|would|can|could|presents|presented|"
    r"reports|reported|denies|denied|complains|lives|born|aged|seen|admitted|"
    r"discharged|referred|evaluated|examined|diagnosed|treated|ordered|"
    r"prescribed|confirmed|suspected)\b)",
    re.IGNORECASE,
)

_NON_NAME_TITLE_WORDS = frozenset(
    {
        "normal",
        "normale",
        "stable",
        "sinus",
        "brain",
        "relapse",
        "pas",
        "aucun",
        "aucune",
        "denies",
        "no",
        "negative",
        "positive",
        "syndrome",
        "maladie",
        "signe",
        "score",
        "echelle",
        "échelle",
        "phototype",
        "bilan",
        "examen",
        "consultation",
        "diagnostic",
        "traitement",
        "antécédent",
        "antecedent",
        "motif",
        "conclusion",
        "histoire",
        "history",
        "summary",
        "note",
        "name",
        "info",
        "demographics",
        "assessment",
        "plan",
        "education",
        "consent",
        "status",
        "record",
        "chart",
        "file",
        "data",
        "unknown",
        "anonymous",
        "male",
        "female",
        "homme",
        "femme",
        "enfant",
        "adulte",
        "masculin",
        "féminin",
        "feminin",
        "hospital",
        "clinic",
        "hôpital",
        "hopital",
        "clinique",
        "service",
        "urgences",
        "nom",
        "prénom",
        "prenom",
        "age",
        "âge",
        "sexe",
        "adresse",
        "téléphone",
        "telephone",
        "date",
        "dossier",
        "identité",
        "identite",
        "janvier",
        "février",
        "fevrier",
        "mars",
        "avril",
        "mai",
        "juin",
        "juillet",
        "août",
        "aout",
        "septembre",
        "octobre",
        "novembre",
        "décembre",
        "decembre",
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
        "lundi",
        "mardi",
        "mercredi",
        "jeudi",
        "vendredi",
        "samedi",
        "dimanche",
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    }
)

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

_SCALE_HONORIFIC_GUARD_HEADS = frozenset(
    {"bristol", "fitzpatrick", "glasgow", "child-pugh", "nyha", "apgar", "meld", "karnofsky"}
)

_CLINICAL_NUMERIC_PATTERNS = (
    re.compile(
        r"(?i)\b(TA|PA|TAS|TAD|BP|FC|HR|FR|RR|FEVG|LVEF|SpO2|SaO2|GCS|Apgar|acuité|acuite|"
        r"testing(?:[ \t]+musculaire)?|Bristol|Fitzpatrick|Glasgow|MELD|Karnofsky|"
        r"score|échelle|echelle|index)"
        r"(?:[ \t]*[:=][ \t]*|[ \t]+(?:(?:type|grade|stade|à)[ \t]+)?)"
        r"\d{1,3}(?:[.,]\d+)?(?:[ \t]*/[ \t]*\d{1,3}(?:[.,]\d+)?)?(?!\d)"
        r"(?![ \t]+(?:enfants?|ans?|jours?|mois|semaines?|heures?|fois|"
        r"children|kids|years?|days?|months?|weeks?|hours?|times?)\b)"
    ),
    re.compile(
        r"(?i)\b(Fitzpatrick|NYHA|phototype|classe|stade|grade|score|échelle|echelle|index)"
        r"(?:[ \t]*[:=][ \t]*|[ \t]+(?:(?:type|grade|stade)[ \t]+)?)"
        r"(?-i:IV|VI{0,3}|I{1,3}|IX|X)\b"
    ),
    re.compile(
        r"(?i)\b\d{1,4}(?:[.,]\d+)?[ \t]*"
        r"(?:mg|mcg|µg|μg|g|kg|ml|cl|L|UI|IU|U|%|mmHg|bpm|cpm|kcal|kJ|mmol|mEq|°C)"
        r"(?:[ \t]*/[ \t]*(?:kg|j|jour|d|day|h|heure|hour|m2|m²|L))?(?!\w)"
    ),
    re.compile(
        r"\b(?:(?i:SpO2|SaO2|HbA1c|glycémie|glycemie)|CRP|VS|INR)[ \t]*[:=]?[ \t]*"
        r"\d{1,3}(?:[.,]\d+)?(?![ \t]*/[ \t]*\d{1,2}[ \t]*/[ \t]*\d{4})(?![ \t-]*years?)"
        r"[ \t]*(?:(?i:%|g/L|mg/L|mmol/L))?(?!\w)"
    ),
    re.compile(
        r"(?i)\b(?:score|échelle|echelle)[ \t]+(?:de[ \t]+)?"
        r"(?:Glasgow|Apgar|Bristol|Fitzpatrick|Child-Pugh)[ \t]*(?:[:=][ \t]*|(?:à|type)[ \t]+)?"
        r"(?:\d{1,3}(?:[ \t]*/[ \t]*\d{1,3})?|(?-i:IV|VI{0,3}|I{1,3}|IX|X)|(?-i:[A-C]))\b"
    ),
    re.compile(
        r"(?i)\b(?:Bristol|Fitzpatrick|Glasgow|Child-Pugh|NYHA)[ \t]+"
        r"(?:[1-9][ \t]*[-–][ \t]*(?:[1-9]|1[0-5])|"
        r"(?-i:IV|VI{0,3}|I{1,3})[ \t]*[-–][ \t]*(?-i:IV|VI{0,3}|I{1,3}))\b"
    ),
    re.compile(r"(?i)\bChild-Pugh[ \t]+(?-i:[A-C])\b"),
)

_CLINICAL_NEGATION_PATTERNS = (
    re.compile(
        r"\b(?:[Pp]as\s+d(?:e|u|['’])\s*[a-zà-ÿ'’-]+(?:\s+[a-zà-ÿ'’-]+){0,2}|"
        r"[Aa]ucun(?:e)?\s+[a-zà-ÿ'’-]+(?:\s+[a-zà-ÿ'’-]+){0,2}|"
        r"[Dd]enies\s+[a-z-]+(?:\s+[a-z-]+){0,3}|"
        r"[Nn]o\s+(?:history\s+of\s+)?[a-z-]+(?:\s+[a-z-]+){0,3}|"
        r"[Nn]egative\s+for\s+(?:[a-z-]+|COVID-19)(?:\s+[a-z-]+){0,2})\b"
    ),
)

_ISO_DATETIME_RE = re.compile(
    r"(?<!\d)(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?"
    r"(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?(?!\d)"
)
_ISO_DATE_RE = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")
_DMY_RE = re.compile(r"(?<!\d)(\d{1,2})([/.-])(\d{1,2})\2(\d{4})(?!\d)")
_YMD_SLASH_RE = re.compile(r"(?<!\d)(\d{4})/(\d{2})/(\d{2})(?!\d)")
_FR_MONTHS = {
    "janvier": 1,
    "février": 2,
    "fevrier": 2,
    "mars": 3,
    "avril": 4,
    "mai": 5,
    "juin": 6,
    "juillet": 7,
    "août": 8,
    "aout": 8,
    "septembre": 9,
    "octobre": 10,
    "novembre": 11,
    "décembre": 12,
    "decembre": 12,
}
_FR_MONTH_NAMES = [
    "",
    "janvier",
    "février",
    "mars",
    "avril",
    "mai",
    "juin",
    "juillet",
    "août",
    "septembre",
    "octobre",
    "novembre",
    "décembre",
]
_EN_MONTHS = {
    "january": 1,
    "february": 2,
    "march": 3,
    "april": 4,
    "may": 5,
    "june": 6,
    "july": 7,
    "august": 8,
    "september": 9,
    "october": 10,
    "november": 11,
    "december": 12,
}
_EN_MONTH_NAMES = [
    "",
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
]
_FR_TEXT_DATE_RE = re.compile(
    r"(?i)(?<!\d)(\d{1,2})(?:er|re)?\s+(" + "|".join(_FR_MONTHS) + r")\s+(\d{4})(?!\d)"
)
_EN_TEXT_DATE_MDY_RE = re.compile(
    r"(?i)\b(" + "|".join(_EN_MONTHS) + r")\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})(?!\d)"
)
_EN_TEXT_DATE_DMY_RE = re.compile(
    r"(?i)(?<!\d)(\d{1,2})(?:st|nd|rd|th)?\s+(" + "|".join(_EN_MONTHS) + r")\s+(\d{4})(?!\d)"
)
_BIRTH_YEAR_RE = re.compile(r"(?i)\b(?:n[eé](?:\(e\)|e)?\s+en|born\s+in)\s+((?:18|19|20)\d{2})\b")
_BIRTH_PREFIX_FULL = (
    r"(?:n[eé](?:\(e\)|e)?\s+le\s+|born(?:\s+on)?\s+|"
    r"(?:DOB|date\s+de\s+naissance|date\s+of\s+birth)(?:\s*[:=]\s*|\s+))"
)
_BIRTH_FULL_DATE_RE = re.compile(
    r"(?i)\b"
    + _BIRTH_PREFIX_FULL
    + r"(?:(\d{4})-(\d{2})-(\d{2})|(\d{1,2})([/.-])(\d{1,2})\5(\d{4}))(?!\d)"
)
_ALL_MONTHS = {**_FR_MONTHS, **_EN_MONTHS}
_BIRTH_TEXT_DMY_RE = re.compile(
    r"(?i)\b"
    + _BIRTH_PREFIX_FULL
    + r"(\d{1,2})(?:er|re|st|nd|rd|th)?\s+("
    + "|".join(_ALL_MONTHS)
    + r")\s+(\d{4})(?!\d)"
)
_BIRTH_TEXT_MDY_RE = re.compile(
    r"(?i)\b(?:born(?:\s+on)?\s+|(?:DOB|date\s+of\s+birth)(?:\s*[:=]\s*|\s+))"
    r"(" + "|".join(_EN_MONTHS) + r")\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})(?!\d)"
)
_FAMILY_HISTORY_AGE_RE = re.compile(
    r"(?i)\b(?:mère|mere|père|pere|grand-mère|grand-mere|grand-père|grand-pere|"
    r"frère|frere|sœur|soeur|oncle|tante|mother|father|grandmother|grandfather|"
    r"décédé(?:e)?\s+à|decede(?:e)?\s+a|died\s+at)\b"
)
_EXPLICIT_AGE_FR_RE = re.compile(
    r"(?i)\b(?:(?:[âa]g[ée](?:\(e\)|e)?)\s+de\s+|de\s+)?(9\d|1[01]\d)\s+ans\b"
)
_EXPLICIT_AGE_EN_RE = re.compile(
    r"(?i)\b(?:(9\d|1[01]\d)[\s-]*(?:years?[\s-]*old|y\.?/?o(?:\.(?=[ \t]+[a-z])|\.)?|yrs?\s+old)|"
    r"aged?[ \t]*:?[ \t]*(9\d|1[01]\d)(?:[ \t]+(?:years?(?:[ \t]+old)?|yrs?))?)\b"
)


def age_bracket_token(age: int) -> str:
    """Map an exact age to a coarse clinical age-bracket token (ADR-0008)."""

    if age <= 1:
        return "[AGE_0_1]"
    if age <= 5:
        return "[AGE_2_5]"
    if age <= 11:
        return "[AGE_6_11]"
    if age <= 17:
        return "[AGE_12_17]"
    if age <= 29:
        return "[AGE_18_29]"
    if age <= 39:
        return "[AGE_30_39]"
    if age <= 49:
        return "[AGE_40_49]"
    if age <= 59:
        return "[AGE_50_59]"
    if age <= 69:
        return "[AGE_60_69]"
    if age <= 79:
        return "[AGE_70_79]"
    if age <= 89:
        return "[AGE_80_89]"
    return "[AGE_90_PLUS]"


def detect_protected_spans(text: str) -> list[ProtectedSpan]:
    """Return merged clinical spans that numeric/date detectors must skip."""

    if not text:
        return []
    spans: list[ProtectedSpan] = []
    for pattern in _CLINICAL_NUMERIC_PATTERNS:
        for match in pattern.finditer(text):
            surface = match.group(0)
            head = re.split(r"[\s:=]+", surface.strip(), maxsplit=1)[0].lower()
            if head in _SCALE_HONORIFIC_GUARD_HEADS:
                before = text[max(0, match.start() - 32) : match.start()]
                if _HONORIFIC_BEFORE_PROTECTED_RE.search(before):
                    continue
                if re.search(r"[ \t:=]I$", surface) and _PRONOUN_I_FOLLOWERS_RE.match(
                    text[match.end() :]
                ):
                    continue
            spans.append(
                ProtectedSpan(
                    start=match.start(),
                    end=match.end(),
                    kind="clinical_numeric",
                    surface=surface,
                )
            )
    for pattern in _CLINICAL_NEGATION_PATTERNS:
        for match in pattern.finditer(text):
            spans.append(
                ProtectedSpan(
                    start=match.start(),
                    end=match.end(),
                    kind="clinical_negation",
                    surface=match.group(0),
                )
            )
    return merge_protected_spans(spans, text)


def merge_protected_spans(spans: list[ProtectedSpan], text: str = "") -> list[ProtectedSpan]:
    if not spans:
        return []
    ordered = sorted(spans, key=lambda item: (item.start, item.end))
    merged: list[ProtectedSpan] = [ordered[0]]
    for span in ordered[1:]:
        last = merged[-1]
        if span.start <= last.end:
            preferred_kind = (
                "clinical_numeric" if "clinical_numeric" in {last.kind, span.kind} else last.kind
            )
            new_end = max(last.end, span.end)
            merged[-1] = ProtectedSpan(
                start=last.start,
                end=new_end,
                kind=preferred_kind,
                surface=text[last.start : new_end] if text else last.surface,
            )
        else:
            merged.append(span)
    return merged


def text_slice(text: str | None, start: int, end: int) -> str:
    """Placeholder surface for merged spans (never used for logging)."""

    if text is None:
        return ""
    return text[start:end]


def _overlaps(start: int, end: int, spans: list[ProtectedSpan] | list[SpanCandidate]) -> bool:
    return any(start < span.end and end > span.start for span in spans)


def _id_spans(text: str, protected: list[ProtectedSpan]) -> list[SpanCandidate]:
    candidates: list[SpanCandidate] = []
    for match in _ID_CANDIDATE_RE.finditer(text):
        if _overlaps(match.start(), match.end(), protected):
            continue
        value = match.group(0)
        if validate_niss(value):
            candidates.append(_candidate(match, Kind.NATIONAL_ID.value, "checksum_niss", 0.99))
        elif validate_nir(value):
            candidates.append(_candidate(match, Kind.NATIONAL_ID.value, "checksum_nir", 0.99))
        elif validate_nhs(value):
            candidates.append(_candidate(match, Kind.NATIONAL_ID.value, "checksum_nhs", 0.95))
    for match in _NIR_CORSICA_RE.finditer(text):
        if _overlaps(match.start(), match.end(), protected + candidates):
            continue
        if validate_nir(match.group(0)):
            candidates.append(_candidate(match, Kind.NATIONAL_ID.value, "checksum_nir", 0.99))
    for pattern in (_INAMI_CONTEXT_RE, _INAMI_DASHED_RE):
        for match in pattern.finditer(text):
            start, end = match.start(1), match.end(1)
            if _overlaps(start, end, protected + candidates):
                continue
            if validate_inami(match.group(1)):
                candidates.append(
                    SpanCandidate(
                        start=start,
                        end=end,
                        role=Role.PII,
                        kind=Kind.PRACTITIONER.value,
                        value=match.group(1),
                        source="checksum_inami",
                        confidence=0.98,
                    )
                )
    for match in _RPPS_CONTEXT_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, protected + candidates):
            continue
        if validate_rpps(match.group(1)):
            candidates.append(
                SpanCandidate(
                    start=start,
                    end=end,
                    role=Role.PII,
                    kind=Kind.PRACTITIONER.value,
                    value=match.group(1),
                    source="checksum_rpps",
                    confidence=0.97,
                )
            )
    for match in _FINESS_CONTEXT_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, protected + candidates):
            continue
        if validate_finess(match.group(1)):
            candidates.append(
                SpanCandidate(
                    start=start,
                    end=end,
                    role=Role.PII,
                    kind=Kind.ORGANIZATION.value,
                    value=match.group(1),
                    source="checksum_finess",
                    confidence=0.97,
                )
            )
    for match in _SSN_RE.finditer(text):
        if not _overlaps(match.start(), match.end(), protected + candidates) and validate_ssn(
            match.group(0)
        ):
            candidates.append(_candidate(match, Kind.NATIONAL_ID.value, "checksum_ssn", 0.95))
    for match in _SSN_CONTEXT_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, protected + candidates):
            continue
        if validate_ssn(match.group(1)):
            candidates.append(
                SpanCandidate(
                    start=start,
                    end=end,
                    role=Role.PII,
                    kind=Kind.NATIONAL_ID.value,
                    value=match.group(1),
                    source="checksum_ssn",
                    confidence=0.95,
                )
            )
    return candidates


def _match_valid_iban(text: str, start: int, end: int) -> tuple[int, int] | None:
    cur_end = end
    if text[start : start + 2].isupper():
        while cur_end - start >= 15:
            stripped = re.sub(r"[ \t]+[a-z]+$", "", text[start:cur_end])
            if len(stripped) == cur_end - start:
                break
            cur_end = start + len(stripped)
    while cur_end - start >= 15:
        candidate = text[start:cur_end]
        if validate_iban(candidate):
            return start, cur_end
        trimmed = re.sub(r"[ \t-]+[A-Za-z0-9]+$", "", candidate)
        if len(trimmed) == len(candidate):
            break
        cur_end = start + len(trimmed)
    return None


def _overlaps_numeric(start: int, end: int, protected: list[ProtectedSpan]) -> bool:
    return any(
        span.kind == "clinical_numeric" and start < span.end and end > span.start
        for span in protected
    )


def _trim_address_span(
    text: str,
    start: int,
    end: int,
    protected: list[ProtectedSpan],
) -> tuple[int, int] | None:
    surface = text[start:end].rstrip(" .,;")
    if not surface:
        return None
    cur_end = start + len(surface)
    tokens = list(re.finditer(r"\S+", text[start:cur_end]))
    # Keep at least street number + street type + first street token (3 tokens),
    # truncating before any sentence/clinical connector token.
    for idx, tok in enumerate(tokens):
        if idx < 3:
            continue
        word = tok.group(0).lower().strip(",.;:")
        if word in _ADDRESS_TAIL_STOPWORDS:
            cur_end = start + tokens[idx - 1].end()
            break
    cur_end = start + len(text[start:cur_end].rstrip(" .,;"))
    while cur_end > start:
        chunk = text[start:cur_end]
        if _overlaps(start, cur_end, protected):
            parts = chunk.rsplit(None, 1)
            if len(parts) < 2:
                return None
            cur_end = start + len(parts[0].rstrip(" ,"))
            continue
        break
    final_surface = text[start:cur_end].strip()
    if len(final_surface.split()) < 3:
        return None
    return start, cur_end


def _scan_name_span(
    text: str,
    start_pos: int,
    *,
    protected: list[ProtectedSpan],
    existing: list[SpanCandidate],
    require_title_first: bool,
) -> tuple[int, int] | None:
    pos = start_pos
    parts: list[tuple[int, int, str, bool]] = []
    first_was_upper_all = False

    for index in range(3):
        if index > 0:
            ws_match = re.match(r"[ \t]+", text[pos:])
            if not ws_match:
                break
            pos += ws_match.end()
        if pos >= len(text):
            break

        # Try particle + head word (e.g. "de la Roche", "De La Roche", "d'Ormesson", "van der Berg")
        particle_match = _NAME_PARTICLE_PREFIX_RE.match(text[pos:])
        if particle_match is not None:
            part_start = pos
            head_pos = pos + particle_match.end()
            token_match = _NAME_TOKEN_RE.match(text[head_pos:])
            if token_match is None:
                break
            head_word = re.sub(r"['’]s$", "", token_match.group(0)).rstrip("'-’")
            if len(head_word) < 2:
                break
            tok_end = head_pos + len(head_word)
            head_low = head_word.lower()
            particle_low = particle_match.group(0).strip().lower()
            if require_title_first and index == 0 and head_word[0].islower():
                break
            if (
                head_low in _PARTICLE_NON_NAME_HEADS
                or head_word in _CLINICAL_ACRONYMS
                or (head_word.isupper() and head_word in _CLINICAL_ACRONYMS)
            ):
                break
            if (
                index > 0
                and particle_low in {"de", "du", "des"}
                and head_word[0].islower()
                and head_low in _NAME_STOPWORDS
            ):
                break
            if index == 0:
                if _overlaps(part_start, tok_end, existing) or _overlaps_numeric(
                    part_start, tok_end, protected
                ):
                    break
            elif _overlaps(part_start, tok_end, protected + existing):
                break
            if index == 0:
                first_was_upper_all = head_word.isupper() and len(head_word) >= 2
            parts.append((part_start, tok_end, text[part_start:tok_end], True))
            pos = tok_end
            continue

        # Try initial like "J." followed by a surname
        initial_match = _NAME_INITIAL_RE.match(text[pos:])
        if initial_match is not None and index < 2:
            after_init = text[pos + initial_match.end() :]
            if re.match(r"[ \t]+[A-Za-zÀ-ÿ]{2,}", after_init):
                tok_end = pos + initial_match.end()
                if not _overlaps(pos, tok_end, protected + existing):
                    parts.append((pos, tok_end, text[pos:tok_end], False))
                    pos = tok_end
                    continue

        token_match = _NAME_TOKEN_RE.match(text[pos:])
        if token_match is None:
            break
        raw_word = token_match.group(0)
        word = re.sub(r"['’]s$", "", raw_word).rstrip("'-’")
        if len(word) < 2:
            break
        tok_end = pos + len(word)
        w_low = word.lower()

        if index == 0:
            if _overlaps(pos, tok_end, existing) or _overlaps_numeric(pos, tok_end, protected):
                break
        elif _overlaps(pos, tok_end, protected + existing):
            break

        if word in _CLINICAL_ACRONYMS or (word.isupper() and word in _CLINICAL_ACRONYMS):
            break

        if index == 0:
            if require_title_first:
                if not word[0].isupper():
                    break
                if word.isupper() and len(word) <= 4:
                    break
                if w_low in _NON_NAME_TITLE_WORDS or w_low in _NAME_STOPWORDS:
                    break
            else:
                if w_low in _NAME_STOPWORDS:
                    break
            first_was_upper_all = word.isupper() and len(word) >= 2
        else:
            if word[0].isupper():
                if w_low in _NON_NAME_TITLE_WORDS or w_low in _NAME_STOPWORDS:
                    break
                if word.isupper() and len(word) <= 3 and not first_was_upper_all:
                    break
            else:
                if w_low in _NAME_STOPWORDS:
                    break
                if (
                    w_low.endswith(
                        ("ique", "iques", "é", "ée", "és", "ées", "able", "ables", "ible", "ibles")
                    )
                    or (len(w_low) >= 8 and w_low.endswith("ment"))
                    or (len(w_low) >= 6 and w_low.endswith("ed"))
                ):
                    break
                has_name_punct = "-" in word or "'" in word or "’" in word
                if not (
                    index == 1
                    and (has_name_punct or _LOWERCASE_SURNAME_FOLLOW_RE.match(text[tok_end:]))
                ):
                    break

        parts.append((pos, tok_end, word, False))
        pos = tok_end

    if not parts:
        return None
    # Drop trailing bare initial (e.g. "M. J." without a surname)
    while parts and _NAME_INITIAL_RE.fullmatch(parts[-1][2]):
        parts.pop()
    if not parts:
        return None
    return parts[0][0], parts[-1][1]


def _detect_honorific_and_patient_names(
    text: str,
    protected: list[ProtectedSpan],
    existing: list[SpanCandidate],
) -> list[SpanCandidate]:
    found: list[SpanCandidate] = []
    occupied: list[SpanCandidate] = list(existing)

    for match in _HONORIFIC_TRIGGER_RE.finditer(text):
        title = match.group("title").strip().rstrip(".").lower()
        span = _scan_name_span(
            text,
            match.end(),
            protected=protected,
            existing=occupied,
            require_title_first=False,
        )
        if span is None:
            continue
        start, end = span
        raw_name = text[start:end].rstrip(".")
        end = start + len(raw_name)
        if not raw_name:
            continue
        kind = Kind.PRACTITIONER.value if title in _PRACTITIONER_TITLES else Kind.PATIENT.value
        candidate = SpanCandidate(
            start=start,
            end=end,
            role=Role.PII,
            kind=kind,
            value=raw_name,
            source="honorific_name",
            confidence=0.9,
        )
        found.append(candidate)
        occupied.append(candidate)

    for match in _PATIENT_LABEL_TRIGGER_RE.finditer(text):
        has_colon = ":" in match.group("sep")
        span = _scan_name_span(
            text,
            match.end(),
            protected=protected,
            existing=occupied,
            require_title_first=not has_colon,
        )
        if span is None:
            continue
        start, end = span
        raw_name = text[start:end].rstrip(".")
        end = start + len(raw_name)
        if not raw_name:
            continue
        candidate = SpanCandidate(
            start=start,
            end=end,
            role=Role.PII,
            kind=Kind.PATIENT.value,
            value=raw_name,
            source="patient_label_name",
            confidence=0.86,
        )
        found.append(candidate)
        occupied.append(candidate)

    return found


def _candidate(match: re.Match[str], kind: str, source: str, confidence: float) -> SpanCandidate:
    return SpanCandidate(
        start=match.start(),
        end=match.end(),
        role=Role.PII,
        kind=kind,
        value=match.group(0),
        source=source,
        confidence=confidence,
    )


def detect_structured_spans(
    text: str,
    protected: list[ProtectedSpan] | None = None,
    *,
    language: str = "fr",
    age_strategy: str = "eu_brackets",
) -> list[SpanCandidate]:
    """Detect IDs, contacts, addresses and honorific-anchored names."""

    if not text:
        return []
    protected = protected or []
    candidates: list[SpanCandidate] = []
    candidates.extend(_id_spans(text, protected))

    pos = 0
    while (match := _IBAN_RE.search(text, pos)) is not None:
        matched_iban = _match_valid_iban(text, match.start(), match.end())
        if matched_iban is None:
            pos = match.start() + 1
            continue
        i_start, i_end = matched_iban
        pos = max(i_end, match.start() + 1)
        if _overlaps(i_start, i_end, protected + candidates):
            continue
        candidates.append(
            SpanCandidate(
                start=i_start,
                end=i_end,
                role=Role.PII,
                kind=Kind.IBAN.value,
                value=text[i_start:i_end],
                source="checksum_iban",
                confidence=0.99,
            )
        )

    date_spans = detect_dates(text, protected, language=language, age_strategy=age_strategy)
    blocked_for_phone = protected + candidates + date_spans

    for match in _PHONE_RE.finditer(text):
        if _overlaps(match.start(), match.end(), blocked_for_phone):
            continue
        digits = _digits(match.group(0))
        raw = match.group(0).strip()
        if _DMY_RE.fullmatch(raw) or _YMD_SLASH_RE.fullmatch(raw):
            continue
        if raw.startswith("0.") or re.search(r"\d\.\d+[ \t]+-[ \t]+\d", raw):
            continue
        if not 8 <= len(digits) <= 15:
            continue
        if not (
            raw.startswith("+")
            or raw.startswith("00")
            or raw.startswith("0")
            or raw.startswith("(")
        ):
            continue
        if "/" not in raw and "(" not in raw and not raw.startswith("+"):
            if len(digits) == 10 and validate_nhs(match.group(0)):
                continue
            if validate_niss(match.group(0)) or validate_nir(match.group(0)):
                continue
        candidates.append(_candidate(match, Kind.PHONE.value, "phone", 0.9))

    for match in _US_PHONE_RE.finditer(text):
        if _overlaps(match.start(), match.end(), blocked_for_phone):
            continue
        raw = match.group(0)
        if validate_niss(raw) or validate_nir(raw) or validate_nhs(raw) or validate_ssn(raw):
            continue
        candidates.append(_candidate(match, Kind.PHONE.value, "phone", 0.9))

    for match in _EMAIL_RE.finditer(text):
        if _overlaps(match.start(), match.end(), protected + candidates):
            continue
        candidates.append(_candidate(match, Kind.EMAIL.value, "email", 0.99))

    for addr_re in (_FR_ADDRESS_RE, _EN_ADDRESS_RE):
        pos = 0
        while (match := addr_re.search(text, pos)) is not None:
            trimmed = _trim_address_span(text, match.start(), match.end(), protected)
            if trimmed is None:
                pos = match.start() + 1
                continue
            a_start, a_end = trimmed
            pos = max(a_end, match.start() + 1)
            if _overlaps(a_start, a_end, protected + candidates):
                continue
            candidates.append(
                SpanCandidate(
                    start=a_start,
                    end=a_end,
                    role=Role.PII,
                    kind=Kind.ADDRESS.value,
                    value=text[a_start:a_end],
                    source="address",
                    confidence=0.85,
                )
            )

    candidates.extend(_detect_honorific_and_patient_names(text, protected, candidates))

    deduped: dict[tuple[int, int], SpanCandidate] = {}
    for candidate in candidates:
        key = (candidate.start, candidate.end)
        existing = deduped.get(key)
        if existing is None or candidate.confidence > existing.confidence:
            deduped[key] = candidate
    return sorted(deduped.values(), key=lambda item: (item.start, -(item.end - item.start)))


# ------------------------------------------------------------------------- dates


def detect_dates(
    text: str,
    protected: list[ProtectedSpan] | None = None,
    *,
    language: str = "fr",
    max_exposed_age: int = 89,
    age_strategy: str = "eu_brackets",
) -> list[DateHit]:
    """Detect dates eligible for coherent shifting, skipping clinical spans."""

    if not text:
        return []
    protected = protected or []
    hits: list[DateHit] = []
    occupied: list[tuple[int, int]] = []

    def add(start: int, end: int, style: str) -> None:
        if _overlaps(start, end, protected):
            return
        if any(start < other_end and end > other_start for other_start, other_end in occupied):
            return
        hits.append(DateHit(start=start, end=end, value=text[start:end], style=style))
        occupied.append((start, end))

    today = date.today()
    current_year = today.year
    for match in _BIRTH_FULL_DATE_RE.finditer(text):
        if match.group(1) is not None:
            b_year, b_month, b_day = (
                int(match.group(1)),
                int(match.group(2)),
                int(match.group(3)),
            )
            b_start, b_end = match.start(1), match.end(3)
            bdate: date | None = None
            try:
                bdate = date(b_year, b_month, b_day)
            except ValueError:
                continue
        else:
            first, sep, second, b_year = (
                int(match.group(4)),
                match.group(5),
                int(match.group(6)),
                int(match.group(7)),
            )
            b_start, b_end = match.start(4), match.end(7)
            bdate = None
            order = ("mdy", "dmy") if (language == "en" and sep == "/") else ("dmy", "mdy")
            for fmt in order:
                if fmt == "mdy" and sep != "/":
                    continue
                try:
                    bdate = (
                        date(b_year, first, second) if fmt == "mdy" else date(b_year, second, first)
                    )
                    break
                except ValueError:
                    continue
            if bdate is None:
                continue
        age = max(
            0, current_year - bdate.year - ((today.month, today.day) < (bdate.month, bdate.day))
        )
        if age_strategy == "eu_brackets":
            prefix = text[match.start() : b_start].strip().lower()
            is_label = prefix.startswith(("dob", "date de naissance", "date of birth"))
            span_start = b_start if is_label else match.start()
            span_end = b_end if is_label else match.end()
            add(span_start, span_end, f"age_bracket:{age_bracket_token(age)}")
        elif age > max_exposed_age:
            add(b_start, b_end, "birth_date_cap")

    for match in _BIRTH_TEXT_DMY_RE.finditer(text):
        month = _ALL_MONTHS.get(match.group(2).lower())
        if month is None:
            continue
        try:
            bdate = date(int(match.group(3)), month, int(match.group(1)))
        except ValueError:
            continue
        age = max(
            0, current_year - bdate.year - ((today.month, today.day) < (bdate.month, bdate.day))
        )
        b_start, b_end = match.start(1), match.end(3)
        if age_strategy == "eu_brackets":
            prefix = text[match.start() : b_start].strip().lower()
            is_label = prefix.startswith(("dob", "date de naissance", "date of birth"))
            add(
                b_start if is_label else match.start(),
                b_end if is_label else match.end(),
                f"age_bracket:{age_bracket_token(age)}",
            )
        elif age > max_exposed_age:
            add(b_start, b_end, "birth_date_cap")

    for match in _BIRTH_TEXT_MDY_RE.finditer(text):
        month = _EN_MONTHS.get(match.group(1).lower())
        if month is None:
            continue
        try:
            bdate = date(int(match.group(3)), month, int(match.group(2)))
        except ValueError:
            continue
        age = max(
            0, current_year - bdate.year - ((today.month, today.day) < (bdate.month, bdate.day))
        )
        b_start, b_end = match.start(1), match.end(3)
        if age_strategy == "eu_brackets":
            prefix = text[match.start() : b_start].strip().lower()
            is_label = prefix.startswith(("dob", "date of birth"))
            add(
                b_start if is_label else match.start(),
                b_end if is_label else match.end(),
                f"age_bracket:{age_bracket_token(age)}",
            )
        elif age > max_exposed_age:
            add(b_start, b_end, "birth_date_cap")

    for match in _ISO_DATETIME_RE.finditer(text):
        try:
            date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError:
            continue
        add(match.start(), match.end(), "iso_datetime")
    for match in _ISO_DATE_RE.finditer(text):
        try:
            date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError:
            continue
        add(match.start(), match.end(), "iso_date")
    for match in _YMD_SLASH_RE.finditer(text):
        try:
            date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError:
            continue
        add(match.start(), match.end(), "ymd_slash")
    for match in _DMY_RE.finditer(text):
        first, sep, second, year = (
            int(match.group(1)),
            match.group(2),
            int(match.group(3)),
            int(match.group(4)),
        )
        order = ("mdy", "dmy") if (language == "en" and sep == "/") else ("dmy", "mdy")
        for fmt in order:
            if fmt == "mdy" and sep != "/":
                continue
            try:
                if fmt == "mdy":
                    date(year, first, second)
                else:
                    date(year, second, first)
                add(match.start(), match.end(), fmt)
                break
            except ValueError:
                continue
    for match in _FR_TEXT_DATE_RE.finditer(text):
        month = _FR_MONTHS.get(match.group(2).lower())
        if month is None:
            continue
        try:
            date(int(match.group(3)), month, int(match.group(1)))
        except ValueError:
            continue
        add(match.start(), match.end(), "fr_text")
    for match in _EN_TEXT_DATE_MDY_RE.finditer(text):
        month = _EN_MONTHS.get(match.group(1).lower())
        if month is None:
            continue
        try:
            date(int(match.group(3)), month, int(match.group(2)))
        except ValueError:
            continue
        add(match.start(), match.end(), "en_text_mdy")
    for match in _EN_TEXT_DATE_DMY_RE.finditer(text):
        month = _EN_MONTHS.get(match.group(2).lower())
        if month is None:
            continue
        try:
            date(int(match.group(3)), month, int(match.group(1)))
        except ValueError:
            continue
        add(match.start(), match.end(), "en_text_dmy")
    for match in _BIRTH_YEAR_RE.finditer(text):
        year = int(match.group(1))
        age = max(0, current_year - year)
        if age_strategy == "eu_brackets":
            add(match.start(), match.end(), f"age_bracket:{age_bracket_token(age)}")
        elif age > max_exposed_age:
            add(match.start(1), match.end(1), "birth_year_cap")
    for pattern in (_EXPLICIT_AGE_FR_RE, _EXPLICIT_AGE_EN_RE):
        for match in pattern.finditer(text):
            lookback = text[max(0, match.start() - 40) : match.start()]
            clause = re.split(r"[,.;\n]", lookback)[-1]
            if _FAMILY_HISTORY_AGE_RE.search(clause):
                continue
            raw_age = next((group for group in match.groups() if group is not None), None)
            if raw_age is None:
                continue
            age_val = int(raw_age)
            if age_val > max_exposed_age:
                add(match.start(), match.end(), f"age_bracket:{age_bracket_token(age_val)}")
    return sorted(hits, key=lambda item: item.start)


def parse_date_value(value: str) -> date | None:
    """Parse a standalone FHIR date (YYYY, YYYY-MM or YYYY-MM-DD)."""

    value = value.strip()
    for fmt in ("%Y-%m-%d", "%Y-%m", "%Y"):
        try:
            parsed = datetime.strptime(value, fmt)
            return parsed.date()
        except ValueError:
            continue
    return None


def shift_date_string(value: str, delta_days: int, style: str | None = None) -> str | None:
    """Shift a date/date-time string by ``delta_days`` while preserving style."""

    if style is not None and style.startswith("age_bracket:"):
        return style.split(":", 1)[1]
    if style == "birth_year_cap":
        return "1900"
    if style == "birth_date_cap":
        return "1900-01-01"
    iso_datetime = _ISO_DATETIME_RE.fullmatch(value)
    if iso_datetime:
        try:
            original = date(
                int(iso_datetime.group(1)),
                int(iso_datetime.group(2)),
                int(iso_datetime.group(3)),
            )
        except ValueError:
            return None
        shifted = original + timedelta(days=delta_days)
        suffix = value[value.index("T") :]
        return f"{shifted.isoformat()}{suffix}"
    iso_date = _ISO_DATE_RE.fullmatch(value)
    if iso_date:
        try:
            original = date(int(iso_date.group(1)), int(iso_date.group(2)), int(iso_date.group(3)))
        except ValueError:
            return None
        return (original + timedelta(days=delta_days)).isoformat()
    ymd_slash = _YMD_SLASH_RE.fullmatch(value)
    if ymd_slash:
        try:
            original = date(
                int(ymd_slash.group(1)),
                int(ymd_slash.group(2)),
                int(ymd_slash.group(3)),
            )
        except ValueError:
            return None
        shifted = original + timedelta(days=delta_days)
        return shifted.strftime("%Y/%m/%d")
    dmy = _DMY_RE.fullmatch(value)
    if dmy:
        first, sep, second, year = (
            int(dmy.group(1)),
            dmy.group(2),
            int(dmy.group(3)),
            int(dmy.group(4)),
        )
        if style == "mdy":
            try:
                original = date(year, first, second)
                return (original + timedelta(days=delta_days)).strftime("%m/%d/%Y")
            except ValueError:
                return None
        try:
            original = date(year, second, first)
            return (original + timedelta(days=delta_days)).strftime(f"%d{sep}%m{sep}%Y")
        except ValueError:
            if sep == "/":
                try:
                    original = date(year, first, second)
                    return (original + timedelta(days=delta_days)).strftime("%m/%d/%Y")
                except ValueError:
                    return None
            return None
    fr_text = _FR_TEXT_DATE_RE.fullmatch(value)
    if fr_text:
        month = _FR_MONTHS.get(fr_text.group(2).lower())
        if month is None:
            return None
        try:
            original = date(int(fr_text.group(3)), month, int(fr_text.group(1)))
        except ValueError:
            return None
        shifted = original + timedelta(days=delta_days)
        return f"{shifted.day} {_FR_MONTH_NAMES[shifted.month]} {shifted.year}"
    en_mdy = _EN_TEXT_DATE_MDY_RE.fullmatch(value)
    if en_mdy:
        month = _EN_MONTHS.get(en_mdy.group(1).lower())
        if month is None:
            return None
        try:
            original = date(int(en_mdy.group(3)), month, int(en_mdy.group(2)))
        except ValueError:
            return None
        shifted = original + timedelta(days=delta_days)
        comma = "," if "," in value else ""
        return f"{_EN_MONTH_NAMES[shifted.month]} {shifted.day}{comma} {shifted.year}"
    en_dmy = _EN_TEXT_DATE_DMY_RE.fullmatch(value)
    if en_dmy:
        month = _EN_MONTHS.get(en_dmy.group(2).lower())
        if month is None:
            return None
        try:
            original = date(int(en_dmy.group(3)), month, int(en_dmy.group(1)))
        except ValueError:
            return None
        shifted = original + timedelta(days=delta_days)
        return f"{shifted.day} {_EN_MONTH_NAMES[shifted.month]} {shifted.year}"
    parsed = parse_date_value(value)
    if parsed is not None:
        shifted = parsed + timedelta(days=delta_days)
        if len(value) == 4:
            return f"{shifted.year:04d}"
        if len(value) == 7:
            return shifted.strftime("%Y-%m")
        return shifted.isoformat()
    return None


@dataclass(frozen=True)
class StructuredResult:
    candidates: tuple[SpanCandidate, ...]
    protected: tuple[ProtectedSpan, ...]
    dates: tuple[DateHit, ...]


def detect_structured(
    text: str,
    protected: list[ProtectedSpan] | None = None,
    *,
    language: str = "fr",
    age_strategy: str = "eu_brackets",
) -> StructuredResult:
    """Convenience entry point used by the resolver and tests."""

    protected_spans = list(protected) if protected is not None else detect_protected_spans(text)
    dates = detect_dates(text, protected_spans, language=language, age_strategy=age_strategy)
    candidates = detect_structured_spans(
        text, protected_spans, language=language, age_strategy=age_strategy
    )
    return StructuredResult(
        candidates=tuple(candidates),
        protected=tuple(protected_spans),
        dates=tuple(dates),
    )
