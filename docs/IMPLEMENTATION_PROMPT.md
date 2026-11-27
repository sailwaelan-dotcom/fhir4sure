# Prompt de correction et d'implémentation — FHIR 4sure

> Copie-colle ce prompt tel quel à l'agent chargé de l'implémentation.

---

## Contexte & réinitialisation du périmètre

Le précédent commit `2475be1` ainsi que les anciens stubs/tests `v0` (« évaluateur offline de scribe clinique ») ont été supprimés car ils implémentaient un périmètre obsolète.

**Ta mission** : implémenter intégralement **FHIR 4sure** en tant que **proxy de pseudonymisation HL7 FHIR R4B déployable en production** (entre un système interne SIH/DME et un modèle externe), avec **préservation des éponymes cliniques** (*Bristol*, *Fitzpatrick*, *Takotsubo*/*Takutsubo*, *Cushing*, *Gilbert*, *Berger*, *Wilson*, *Glasgow*, etc.), **arbitrage de conflits PII ↔ éponymes**, et **harness d'évaluation déterministe / Policy-as-Code CI Release Gate**.

---

## Lecture obligatoire avant toute ligne de code

Lis intégralement dans cet ordre avant de créer ou modifier quoi que ce soit :
1. `docs/adr/README.md`
2. Tous les ADRs `docs/adr/0001-*.md` à `docs/adr/0007-*.md`
3. `docs/GOVERNANCE.md`
4. `pyproject.toml` et `.github/workflows/ci.yml`

---

## Contraintes non négociables & interdictions (Anti-Drift)

1. **Zéro vestige `v0` scribe** : ne recrée **aucun** évaluateur de l'ancien périmètre (`CRITICAL_ALLERGY_OMISSION`, `CRITICAL_RED_FLAG_OMISSION`, `DOSAGE_MISMATCH`, `HALLUCINATED_MEDICATION`, `HALLUCINATED_CONDITION`, `NEGATION_FLIP`).
2. **Terminologie exacte** : toujours **HL7 FHIR R4B** (via `fhir.resources` profil R4B / Pydantic v2). Ne jamais écrire « FHIR REST7 ».
3. **Zéro hors-scope cloud/agentique** : n'ajoute aucune intégration GCP, Vertex AI, Google ADK, MCP ou Terraform.
4. **Zéro persistance PII** : aucune base de données, aucun Redis, aucun cache disque. Uniquement RAM éphémère (`POST /v1/proxy/forward`) ou `sealed_context` AEAD AES-256-GCM stateless avec TTL court et rotation multi-clés `kid` (`POST /v1/pseudonymize` + `POST /v1/rehydrate`).
5. **Zéro table propriétaire** : n'embarque pas de tables sous licence (pas de SNOMED CT). Lexique déclaratif YAML/JSON embarqué (~60–80 éponymes FR/EN) + support d'overlay établissement.
6. **Résolution de collisions (ADR-0005)** :
   - Sur collision claire (ex. patient *Jean Cushing* avec *syndrome de Cushing*), **conservation sélective par span** (`M. Cushing` → `[PATIENT_1]`, `syndrome de Cushing` conservé intact).
   - Sur collision ambiguë (ex. *« Cushing stable à 3 mois »*), **fail-closed par défaut (`BLOCK_CONFLICT` / HTTP `422`)** ; en mode opt-in `MASK_AMBIGUOUS`, utiliser exclusivement `[REDACTED_AMBIGUOUS]` — **interdiction absolue** de réutiliser `[PATIENT_1]` (anti-inférence inverse).
   - L'audit de fuite PII dans `eval/` doit être **span-aware** (jamais un simple `token.value in payload`).
7. **Vecteurs cachés FHIR R4B & binaires (ADR-0002)** : traverser `Resource.text.div` (XHTML), `Reference.display`, `extension`, et décoder/nettoyer/ré-encoder `DocumentReference.content[].attachment.data` Base64 texte ; rejeter en **fail-closed (`BLOCK_UNSUPPORTED_BINARY` / HTTP `422`)** tout binaire non texte (PDF, PNG, JPEG, DICOM).
8. **Intégrité clinique & kind-only ops (ADR-0006)** :
   - Protéger les ratios/scores (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`, `acuité 10/10`, `testing 4/5`), posologies (`75 mcg`, `0.5 mg/kg`), constantes (`SpO2 88%`) et négations contre le date-shifting et les détecteurs numériques.
   - Logs JSON et réponses `422` **strictement *kind-only*** (zéro PII brute dans logs, tracebacks, réponses d'erreur ou labels Prometheus).
9. **Frontière NER** : `NullNerDetector` par défaut (CI légère et déterministe) + `SpacyNerDetector` réel dans l'extra optionnel `.[ner]`.

---

## Architecture cible à implémenter

- `pyproject.toml` : dépendances runtime (`fhir.resources`, `pydantic`, `cryptography`, `pyyaml`, `fastapi`, `uvicorn`, `prometheus-client`) et extras `[dev]` (`pytest`, `httpx`, `ruff`), `[api]`, `[ner]` (`spacy`).
- `docs/SPEC.md` : spécification technique alignée sur `ADR-0001`..`0007` (taxonomie des codes d'échec/blocage, format du Provenance Manifest, contrat des 6 métriques du gate).
- `src/fhir4sure/` :
  - `policy.py` : `PrivacyPolicy` (`strict_safe_harbor`, `ambiguity_mode`, seuils `GatePolicy`, `policy_version`).
  - `lexicon/eponyms.yaml` + `lexicon/loader.py` : ~60–80 éponymes FR/EN (`scale_score`, `pathology_syndrome`, `sign_maneuver`, `anatomy_procedure`), variantes orthographiques (`Takutsubo`/`Takotsubo`, `Lasegue`, etc.), déclencheurs syntaxiques, `ambiguity_risk`, hash `lexicon_sha256` et fusion d'overlay établissement.
  - `detectors/anchors.py` : extraction depuis `Patient`/`Practitioner`/`Organization`/`Location`/métadonnées + matching flou borné (`Cusching`).
  - `detectors/structured.py` : validateurs à checksums (**BE NISS mod 97**, **FR NIR/INS mod 97**, **UK NHS mod 11**, **US SSN**, **IBAN mod 97**) + téléphones/emails/adresses/dates/civilités FR & EN + Clinical Integrity Guard (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`, posologies, négations).
  - `detectors/eponyms.py` : détection contextuelle FR/EN des éponymes et variantes.
  - `detectors/ner.py` : protocole `NerDetector`, `NullNerDetector`, `SpacyNerDetector`.
  - `resolver.py` : arbitre 3 états (`PII`, `CLINICAL_EPONYM`, `AMBIGUOUS`) + provenance par span.
  - `crypto.py` : session RAM éphémère, date-shift cohérent $\Delta$, `sealed_context` AES-256-GCM avec TTL + rotation multi-clés `kid` via env, ré-hydratation tolérante aux placeholders hallucinés (`[PATIENT_99]`).
  - `fhir_processor.py` : validation `fhir.resources` R4B, traversée récursive (`text.div`, `Reference.display`, `extension`, Base64 texte), rejet fail-closed des binaires, encapsulation du mode brut en `Bundle` R4B.
  - `proxy.py` : SDK Python (`pseudonymize`, `rehydrate`, `forward` avec adaptateur LLM pluggable) + Provenance Manifest zéro-PII.
  - `logging_utils.py` : logger JSON *kind-only*.
  - `api.py` : FastAPI (`/v1/pseudonymize`, `/v1/rehydrate`, `/v1/proxy/forward`, `/healthz`, `/readyz`, `/metrics`).
  - `eval/evaluators.py` & `eval/gate.py` : audit *span-aware*, 6 métriques (`fhir_r4_validity_rate`, `pii_leak_rate`, `eponym_preservation_rate`, `collision_resolution_accuracy`, `clinical_integrity_rate`, `roundtrip_rehydration_rate`), gate `PASS` / `BLOCK_DEPLOY`.
  - `cli.py` : commandes `fhir4sure gate --dataset ... --json`, `fhir4sure pseudonymize ...`, `fhir4sure serve ...`.
- `datasets/synthetic_cases.json` : 24 à 30 cas synthétiques bilingues FR/BE + EN réalistes couvrant éponymes purs, collisions claires, multi-collisions, notes télégraphiques ambiguës (`BLOCK_CONFLICT` et `MASK_AMBIGUOUS`), pièges date-vs-ratio (`TA 12/8`, `Apgar 9/10`, `GCS 14/15`), vecteurs `text.div`/`Reference.display`/Base64/binaire PDF, checksums NISS/NIR/NHS/SSN, fautes de frappe (`Takutsubo`, `Cusching`), et roundtrip ré-hydratation.
- `tests/` : tests unitaires, tests FastAPI/crypto adversariaux (TTL expiré, bit-flip GCM, rotation/révocation `kid`, `[PATIENT_99]`), test automatisé **Zero-PII-in-Logs**, et tests du gate CI.
- `Dockerfile` : multi-stage non-root prêt pour la production.
- `.github/workflows/ci.yml` : `ruff check`, `ruff format --check`, `pytest -v`, et smoke-test `fhir4sure gate` (vérifiant `PASS` exit `0` sur le proxy nominal et `BLOCK_DEPLOY` exit `2` sur scénarios dégradés).

---

## Vérification finale obligatoire avant de conclure

Exécute et vérifie que **tout** passe à 100 % :
1. `ruff check src tests`
2. `ruff format --check src tests`
3. `pytest -v`
4. `fhir4sure gate --dataset datasets/synthetic_cases.json --json` (doit retourner `PASS` avec exit code `0`)
