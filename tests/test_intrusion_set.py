"""intrusion-set end to end: schema accepts it, builder emits a valid STIX IntrusionSet with
normalized vocab, and spec pairings resolve (or are rewritten) as expected."""

import json

from stix_generator.construction.builder import build_bundle
from stix_generator.extraction.schema import ExtractionResult, entity_tool_schema
from stix_generator.stix.relationships import resolve_relationship
from stix_generator.validation.validator import validate_bundle

IR = {
    "report": {"title": "Notional", "published": "2026-03-12"},
    "entities": [
        {"local_id": "IS1", "type": "intrusion-set", "name": "BRINE LANTERN", "aliases": ["Cobalt Gull", "TA-417"],
         "description": "Espionage cluster.", "evidence_quote": "q",
         "properties": {"resource_level": "Government", "primary_motivation": "organizational gain",
                        "goals": ["logistics intelligence"], "first_seen": "2025-09-01"}},
        {"local_id": "TA1", "type": "threat-actor", "name": "Kestrava intelligence services",
         "description": "State sponsor.", "evidence_quote": "q", "properties": {"roles": ["sponsor"]}},
        {"local_id": "MAL1", "type": "malware", "name": "SALTREED", "description": "Backdoor.",
         "evidence_quote": "q", "properties": {"is_family": True, "malware_types": ["backdoor"]}},
        {"local_id": "LOC1", "type": "location", "name": "Republic of Kestrava", "description": "Fictional.",
         "evidence_quote": "q", "properties": {"region": "Republic of Kestrava"}},
    ],
    "relationships": [
        {"source_local_id": "IS1", "relationship_type": "attributed-to", "target_local_id": "TA1", "evidence_quote": "q"},
        {"source_local_id": "IS1", "relationship_type": "uses", "target_local_id": "MAL1", "evidence_quote": "q"},
        {"source_local_id": "IS1", "relationship_type": "located-at", "target_local_id": "LOC1", "evidence_quote": "q"},
    ],
}


def test_tool_schema_offers_intrusion_set():
    assert "intrusion-set" in json.dumps(entity_tool_schema())


def test_builder_emits_valid_intrusion_set():
    bundle, warnings = build_bundle(ExtractionResult.model_validate(IR))
    objs = json.loads(bundle.serialize())["objects"]
    iset = next(o for o in objs if o["type"] == "intrusion-set")
    assert iset["name"] == "BRINE LANTERN"
    assert iset["aliases"] == ["Cobalt Gull", "TA-417"]
    assert iset["resource_level"] == "government"
    assert iset["primary_motivation"] == "organizational-gain"
    assert iset["goals"] == ["logistics intelligence"]
    assert iset["first_seen"].startswith("2025-09-01")

    rels = {(o["source_ref"].split("--")[0], o["relationship_type"], o["target_ref"].split("--")[0])
            for o in objs if o["type"] == "relationship" and not o["relationship_type"] == "based-on"}
    assert ("intrusion-set", "attributed-to", "threat-actor") in rels
    assert ("intrusion-set", "uses", "malware") in rels
    # threat-actor style "located-at" is rewritten to the intrusion-set verb
    assert ("intrusion-set", "originates-from", "location") in rels
    assert any("originates-from" in w for w in warnings)

    result = validate_bundle(bundle.serialize())
    assert result["is_valid"], result["errors"]


def test_off_vocab_resource_level_moves_to_description():
    ir = json.loads(json.dumps(IR))
    ir["entities"][0]["properties"]["resource_level"] = "nation-state program"
    bundle, warnings = build_bundle(ExtractionResult.model_validate(ir))
    iset = next(o for o in json.loads(bundle.serialize())["objects"] if o["type"] == "intrusion-set")
    assert "resource_level" not in iset
    assert "nation-state program" in iset["description"]
    assert any("resource_level" in w for w in warnings)


def test_spec_pairings_for_intrusion_set():
    assert resolve_relationship("intrusion-set", "targets", "identity") == ("targets", None)
    assert resolve_relationship("campaign", "attributed-to", "intrusion-set") == ("attributed-to", None)
    assert resolve_relationship("malware", "authored-by", "intrusion-set") == ("authored-by", None)
    assert resolve_relationship("intrusion-set", "exploits", "vulnerability")[0] == "targets"
