from __future__ import annotations

import pytest

from fhir4sure.crypto import KeyRing
from fhir4sure.lexicon.loader import EponymLexicon, load_lexicon
from fhir4sure.policy import DEFAULT_POLICY, PrivacyPolicy

TEST_KEYRING = KeyRing(
    keys={"k1": bytes(range(32)), "k2": bytes(range(32, 64))},
    active_kid="k1",
)


@pytest.fixture(scope="session")
def lexicon() -> EponymLexicon:
    return load_lexicon()


@pytest.fixture(scope="session")
def keyring() -> KeyRing:
    return TEST_KEYRING


@pytest.fixture()
def policy() -> PrivacyPolicy:
    return DEFAULT_POLICY


@pytest.fixture()
def cushing_patient() -> dict:
    return {
        "patient": {
            "resourceType": "Patient",
            "name": [{"given": ["Jean"], "family": "Cushing"}],
        }
    }
