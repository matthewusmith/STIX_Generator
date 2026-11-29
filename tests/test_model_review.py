"""Gold review (model call) with a scripted fake client: no network, no API key."""

import pytest

from stix_generator.extraction.schema import ExtractionResult
from stix_generator.review import model_review
from stix_generator.review.model_review import REVIEW_TOOL_NAME, dismiss_key, review_gold
from tests.fake_anthropic import FakeClient

REPORT = "BRINE LANTERN used SALTREED. The actor exploited CVE-2099-21455. rclone was used for exfiltration."

GOLD = ExtractionResult.model_validate({
    "entities": [
        {"local_id": "TA1", "type": "threat-actor", "name": "BRINE LANTERN", "description": "d", "evidence_quote": "BRINE LANTERN used SALTREED"},
        {"local_id": "MAL1", "type": "malware", "name": "SALTREED", "description": "d", "evidence_quote": "used SALTREED"},
        {"local_id": "MAL2", "type": "malware", "name": "rclone", "description": "d", "evidence_quote": "rclone was used"},
        {"local_id": "V1", "type": "vulnerability", "name": "CVE-2099-21455", "description": "d", "evidence_quote": "exploited CVE-2099-21455"},
    ],
    "relationships": [
        {"source_local_id": "TA1", "relationship_type": "uses", "target_local_id": "MAL1", "evidence_quote": "q"},
        {"source_local_id": "TA1", "relationship_type": "uses", "target_local_id": "MAL2", "evidence_quote": "q"},
    ],
})

FLAGS = {"flags": [
    {"kind": "mistyped", "items": ["MAL2"], "explanation": "rclone is a legitimate sync utility.",
     "evidence_quote": "rclone was used for exfiltration", "suggestion": {"action": "retype", "new_type": "tool"}},
    {"kind": "mistyped", "items": ["TA1"], "explanation": "A vendor tracking name.",
     "evidence_quote": "BRINE LANTERN used SALTREED", "suggestion": {"action": "retype", "new_type": "intrusion-set"}},
    {"kind": "overstated-verb", "items": ["R1"], "explanation": "Report says used, fine; example only.",
     "evidence_quote": "rclone was used", "suggestion": {"action": "change-verb", "new_verb": "related-to"}},
]}


def _install(monkeypatch, client):
    monkeypatch.setattr(model_review, "Anthropic", lambda: client)


def test_flags_are_resolved_and_snapshotted(monkeypatch):
    client = FakeClient([{"tool": REVIEW_TOOL_NAME, "input": FLAGS}])
    _install(monkeypatch, client)
    out = review_gold(REPORT, GOLD, model="fake")

    assert len(out["flags"]) == 3
    f0, f1, f2 = out["flags"]
    assert f0["items"] == [{"local_id": "MAL2", "type": "malware", "label": "rclone"}]
    assert f0["suggestion"]["new_type"] == "tool"
    assert f1["suggestion"]["new_type"] == "intrusion-set"
    # R1 is resolved to its triple, so later reordering can't point the flag at the wrong one
    assert f2["relationships"] == [{"source_local_id": "TA1", "relationship_type": "uses", "target_local_id": "MAL2"}]
    assert out["served_by"] == "fake"
    assert out["usage"]["input_tokens"] == 100


def test_request_uses_review_prompt_and_tool_with_fallbacks(monkeypatch):
    client = FakeClient([{"tool": REVIEW_TOOL_NAME, "input": {"flags": []}}])
    _install(monkeypatch, client)
    out = review_gold(REPORT, GOLD, model="fake")
    call = client.calls[0]
    assert out["flags"] == []
    assert call["system"] == model_review.REVIEW_SYSTEM_PROMPT
    assert [t["name"] for t in call["tools"]] == [REVIEW_TOOL_NAME]
    assert call["fallbacks"] == "default"
    text = call["messages"][0]["content"][1]["text"]
    assert "R1 | TA1 -uses-> MAL2" in text and "MAL2 | malware | rclone" in text
    assert call["messages"][0]["content"][0]["cache_control"] == {"type": "ephemeral"}


def test_bad_references_go_back_to_the_model(monkeypatch):
    bad = {"flags": [{"kind": "duplicate", "items": ["NOPE", "MAL1"], "explanation": "x", "evidence_quote": "used SALTREED",
                      "suggestion": {"action": "merge", "merge_into": "MAL1"}}]}
    client = FakeClient([{"tool": REVIEW_TOOL_NAME, "input": bad}, {"tool": REVIEW_TOOL_NAME, "input": FLAGS}])
    _install(monkeypatch, client)
    out = review_gold(REPORT, GOLD, model="fake")
    assert len(client.calls) == 2
    correction = client.calls[1]["messages"][-1]["content"][0]
    assert correction["is_error"] and "NOPE" in correction["content"]
    assert len(out["flags"]) == 3


@pytest.mark.parametrize("flag, why", [
    ({"kind": "mistyped", "items": ["MAL2"], "explanation": "x", "evidence_quote": "q", "suggestion": {"action": "retype", "new_type": "banana"}}, "new_type"),
    ({"kind": "overstated-verb", "items": ["R9"], "explanation": "x", "evidence_quote": "q", "suggestion": {"action": "change-verb", "new_verb": "targets"}}, "R9"),
    ({"kind": "other", "items": ["MAL1"], "explanation": "x", "evidence_quote": " ", "suggestion": {"action": "none"}}, "evidence_quote"),
])
def test_parser_rejects_invalid_flags(flag, why):
    parse = model_review.flag_parser(GOLD)
    with pytest.raises(ValueError, match=why):
        parse({"flags": [flag]})


def test_review_prompt_reuses_extraction_definitions():
    assert "intrusion-set" in model_review.REVIEW_SYSTEM_PROMPT
    assert "originates-from" in model_review.REVIEW_SYSTEM_PROMPT  # the pairing table
    assert "The analyst who corrected this extraction is the authority" in model_review.REVIEW_SYSTEM_PROMPT


def test_dismiss_key_changes_when_the_item_changes():
    flag = {"kind": "mistyped", "items": [{"local_id": "MAL2", "type": "malware", "label": "rclone"}], "relationships": []}
    retyped = {**flag, "items": [{"local_id": "MAL2", "type": "tool", "label": "rclone"}]}
    assert dismiss_key(flag) == dismiss_key({**flag})
    assert dismiss_key(flag) != dismiss_key(retyped)


def test_missing_flags_are_told_apart_by_their_quote():
    a = {"kind": "missing", "items": [], "relationships": [], "evidence_quote": "Command execution on 11 Marimo instances"}
    b = {"kind": "missing", "items": [], "relationships": [], "evidence_quote": "reverse shell attempts against nine Tomcat servers"}
    assert dismiss_key(a) != dismiss_key(b)
    assert dismiss_key(a) == dismiss_key({**a, "evidence_quote": "  Command execution on 11 marimo instances "})
