from __future__ import annotations

import pytest

from fhir4sure.lexicon.loader import load_lexicon


def test_lexicon_size_and_categories(lexicon) -> None:
    assert 60 <= lexicon.size <= 80
    categories = {entry.category for entry in lexicon.entries}
    assert categories == {
        "scale_score",
        "pathology_syndrome",
        "sign_maneuver",
        "anatomy_procedure",
    }


@pytest.mark.parametrize(
    "variant",
    [
        "Bristol",
        "Fitzpatrick",
        "Takotsubo",
        "Takutsubo",
        "Cushing",
        "Gilbert",
        "Berger",
        "Wilson",
        "Glasgow",
        "Lasegue",
        "Sjogren",
        "Behcet",
        "Alzeimer",
    ],
)
def test_required_variants_present(lexicon, variant: str) -> None:
    assert variant in lexicon.surface_folded or any(
        variant.lower() == item.lower() for item in lexicon.surface_folded
    )


def test_hash_is_stable_and_hex(lexicon) -> None:
    fresh = load_lexicon()
    assert lexicon.sha256 == fresh.sha256
    assert len(lexicon.sha256) == 64
    int(lexicon.sha256, 16)


def test_overlay_merges_and_changes_hash(tmp_path, lexicon) -> None:
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text(
        "version: '1.0.0+chu'\n"
        "entries:\n"
        "  - canonical: Testin\n"
        "    category: sign_maneuver\n"
        "    ambiguity_risk: high\n"
        "    variants: [Testin]\n",
        encoding="utf-8",
    )
    merged = load_lexicon(overlay)
    assert merged.size == lexicon.size + 1
    assert merged.sha256 != lexicon.sha256
    assert merged.entries_for_folded_variant("Testin")
    assert merged.version == "1.0.0+chu"


def test_overlay_can_extend_existing_entry(tmp_path, lexicon) -> None:
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text(
        "entries:\n"
        "  - canonical: Cushing\n"
        "    category: pathology_syndrome\n"
        "    variants: [Cushing, Kushing]\n",
        encoding="utf-8",
    )
    merged = load_lexicon(overlay)
    entry = merged.entries_for_folded_variant("Kushing")[0]
    assert entry.canonical == "Cushing"
    assert "Kushing" in entry.variants
