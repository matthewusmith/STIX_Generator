"""The Workbench UI carries its own copies of the entity-type list and the relationship
pairing table (it must work offline, with no server). These tests fail if the copies drift
from the Python originals."""

import re
from pathlib import Path
from typing import get_args

from stix_generator.extraction.schema import EntityType
from stix_generator.stix.relationships import ALLOWED, REWRITES, SCO_NETWORK

HTML = (Path(__file__).resolve().parents[1] / "stix_generator" / "workbench" / "static" / "STIX Workbench.html").read_text(encoding="utf-8")


def _js_list(text: str) -> list[str]:
    return re.findall(r'"([^"]+)"', text)


def test_entity_types_match_schema():
    js = _js_list(re.search(r"const ENTITY_TYPES = \[(.*?)\];", HTML).group(1))
    assert sorted(js) == sorted(get_args(EntityType))


def test_every_entity_type_has_hint_and_colour():
    hints = re.search(r"const TYPE_HINTS = \{(.*?)\n\};", HTML, re.S).group(1)
    colours = re.search(r"const C = \{(.*?)\};", HTML, re.S).group(1)
    for t in get_args(EntityType):
        assert re.search(rf'"{t}"\s*:', hints), f"no hover hint for {t}"
        assert re.search(rf'(^|[\s,{{])("{t}"|{t})\s*:', colours), f"no colour for {t}"


def test_pairing_table_matches_python():
    body = re.search(r"const ALLOWED = \{(.*?)\n\};", HTML, re.S).group(1)
    js: dict[tuple[str, str], set[str]] = {}
    for key, value in re.findall(r'"([a-z-]+\|[a-z-]+)":\s*(\[[^\]]*\]|SCO)', body):
        src, rel = key.split("|")
        targets = set(SCO_NETWORK) if value == "SCO" else set(_js_list(value))
        if "...SCO" in value:
            targets |= SCO_NETWORK
        js[(src, rel)] = targets
    py = {k: set(v) for k, v in ALLOWED.items() if k[0] != "indicator"}  # indicator rows are builder-only
    assert js == py


def test_rewrites_match_python():
    line = re.search(r"const REWRITES = \{(.*?)\};", HTML).group(1)
    js = {k: _js_list(v) for k, v in re.findall(r'"?([a-z-]+)"?:\s*(\[[^\]]*\])', line)}
    assert js == REWRITES


def test_observable_types_match_schema_and_have_hints():
    from stix_generator.extraction.schema import ObservableType

    js = _js_list(re.search(r"const OBSERVABLE_TYPES = \[(.*?)\];", HTML).group(1))
    assert sorted(js) == sorted(get_args(ObservableType))
    hints = re.search(r"const TYPE_HINTS = \{(.*?)\n\};", HTML, re.S).group(1)
    for t in js:
        assert re.search(rf'"{t}"\s*:', hints), f"no hover hint for {t}"
