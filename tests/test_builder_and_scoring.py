import json

from stix_generator.construction.builder import build_bundle
from stix_generator.evaluation.scoring import score_extraction
from stix_generator.extraction.schema import ExtractionResult
from stix_generator.validation.validator import validate_bundle


def test_golden_builds_valid_bundle_with_stable_ids(golden_dict):
    g = ExtractionResult.model_validate(golden_dict)
    b1, _ = build_bundle(g)
    b2, _ = build_bundle(g)
    ids1 = {o["id"] for o in json.loads(b1.serialize())["objects"]}
    ids2 = {o["id"] for o in json.loads(b2.serialize())["objects"]}
    assert ids1 == ids2
    validation = validate_bundle(b1.serialize(pretty=True))
    assert validation["is_valid"], validation["errors"]


def test_bundle_has_report_wrapping_everything(golden_dict):
    g = ExtractionResult.model_validate(golden_dict)
    bundle, _ = build_bundle(g)
    objs = json.loads(bundle.serialize())["objects"]
    reports = [o for o in objs if o["type"] == "report"]
    assert len(reports) == 1
    others = {o["id"] for o in objs if o["type"] != "report" and o["id"] != reports[0]["created_by_ref"]}
    assert set(reports[0]["object_refs"]) == others


def test_scoring_golden_against_itself_is_perfect(golden_dict):
    g = ExtractionResult.model_validate(golden_dict)
    card = score_extraction(g, g)
    assert card.entities_overall.f1 == 1.0
    assert card.observables_overall.f1 == 1.0
    assert card.relationships_overall.f1 == 1.0
    assert card.relationships_conditional.f1 == 1.0


def test_conditional_score_separates_missing_endpoint_from_missing_link(golden_dict):
    g = ExtractionResult.model_validate(golden_dict)
    pred = json.loads(json.dumps(golden_dict))
    # Drop one entity: relationships touching it become overall-FN but not conditional-FN.
    dropped = pred["entities"].pop()
    pred["relationships"] = [
        r for r in pred["relationships"]
        if dropped["local_id"] not in (r["source_local_id"], r["target_local_id"])
    ]
    # Change one surviving verb: an overall-FN+FP *and* a conditional-FN+FP with a verb mismatch.
    pred["relationships"][0]["relationship_type"] = "related-to"
    p = ExtractionResult.model_validate(pred)
    card = score_extraction(g, p)
    assert card.relationships_conditional.fn == 1
    assert card.relationships_conditional.fp == 1
    assert card.relationships_overall.fn > card.relationships_conditional.fn
    assert len(card.verb_mismatches) == 1


def test_observable_type_mismatch_is_flagged():
    from stix_generator.construction.builder import _value_matches_type, build_bundle
    from stix_generator.extraction.schema import ExtractionResult

    assert _value_matches_type("ipv4-addr", "203.0.113.47")
    assert _value_matches_type("ipv4-addr", "203.0.113.0/24")
    assert not _value_matches_type("ipv4-addr", "evil.example")
    assert not _value_matches_type("ipv4-addr", "2001:db8::25")
    assert _value_matches_type("ipv6-addr", "2001:db8::25")
    assert _value_matches_type("domain-name", "portal-sync.harbornet.example")
    assert not _value_matches_type("domain-name", "203.0.113.47")
    assert _value_matches_type("url", "https://cdn.example.test/assets/v2/sync.js")
    assert _value_matches_type("url", "pkg-mirror.example.test/dist/x.tgz")
    assert not _value_matches_type("url", "just-a-domain.example")

    ir = ExtractionResult.model_validate({
        "entities": [],
        "observables": [{"local_id": "O1", "observable_type": "ipv4-addr", "value": "evil.example", "evidence_quote": "q"}],
    })
    _, warnings = build_bundle(ir)
    assert any("doesn't look like a valid ipv4-addr value" in w for w in warnings)


def test_aliases_only_on_types_that_allow_them():
    import json
    from stix_generator.construction.builder import build_bundle
    from stix_generator.extraction.schema import ExtractionResult
    from stix_generator.validation.validator import validate_bundle

    ir = ExtractionResult.model_validate({"entities": [
        {"local_id": "V1", "type": "vulnerability", "name": "CVE-2099-12345", "aliases": ["PortalPwn"],
         "description": "A flaw.", "properties": {"cve_id": "CVE-2099-12345"}},
        {"local_id": "I1", "type": "identity", "name": "Acme", "aliases": ["Acme Corp"], "description": "Victim."},
        {"local_id": "M1", "type": "malware", "name": "SALTREED", "aliases": ["SaltRead"], "description": "Backdoor."},
    ]})
    bundle, _ = build_bundle(ir)
    objs = {o["type"]: o for o in json.loads(bundle.serialize())["objects"]}
    assert "aliases" not in objs["vulnerability"] and "PortalPwn" in objs["vulnerability"]["description"]
    assert "aliases" not in objs["identity"] and "Acme Corp" in objs["identity"]["description"]
    assert objs["malware"]["aliases"] == ["SaltRead"]
    assert validate_bundle(bundle.serialize())["is_valid"]
