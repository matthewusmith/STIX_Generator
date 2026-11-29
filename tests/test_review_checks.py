"""Deterministic pre-save checks: each check fires on the problem it targets and stays
quiet on legitimate look-alikes."""

from stix_generator.extraction.schema import ExtractionResult
from stix_generator.review.checks import run_checks

TEXT = "APT Example used Hermes Agent and Qwen and Qwen Code. It contacted 203.0.113.47 and evil.example."


def _ir(entities=(), observables=(), relationships=()):
    return ExtractionResult.model_validate({"entities": list(entities), "observables": list(observables),
                                           "relationships": list(relationships)})


def E(i, t, name, aliases=(), quote="APT Example used Hermes Agent", props=None):
    return {"local_id": i, "type": t, "name": name, "aliases": list(aliases), "description": "d",
            "evidence_quote": quote, "properties": props or {}}


def O(i, t, v, quote="contacted 203.0.113.47"):
    return {"local_id": i, "observable_type": t, "value": v, "evidence_quote": quote}


def R(s, v, t, quote="APT Example used Hermes Agent"):
    return {"source_local_id": s, "relationship_type": v, "target_local_id": t, "evidence_quote": quote}


def kinds(ir):
    return [f["kind"] for f in run_checks(ir, TEXT)]


def test_clean_extraction_has_no_warnings():
    ir = _ir([E("TA1", "threat-actor", "APT Example"), E("T1", "tool", "Hermes Agent")],
             [O("IP1", "ipv4-addr", "203.0.113.47")],
             [R("TA1", "uses", "T1"), R("T1", "related-to", "IP1")])
    assert all(f["severity"] == "info" for f in run_checks(ir, TEXT))


def test_alias_duplicate_and_cross_type_name():
    ir = _ir([E("T1", "tool", "Hermes Agent"), E("T2", "tool", "Hermes", aliases=["Hermes Agent"]),
              E("M1", "malware", "hermes agent")])
    found = run_checks(ir, TEXT)
    dup = [f for f in found if f["kind"] == "duplicate"]
    cross = [f for f in found if f["kind"] == "same-name-different-type"]
    assert dup and set(dup[0]["items"]) == {"T1", "T2"}
    assert len(cross) == 2  # T1~M1 and T2~M1


def test_qwen_and_qwen_code_are_not_duplicates():
    ir = _ir([E("T1", "tool", "Qwen", quote="Qwen"), E("T2", "tool", "Qwen Code", quote="Qwen Code")])
    assert not {"duplicate", "near-duplicate"} & set(kinds(ir))


def test_numbered_groups_are_not_near_duplicates():
    ir = _ir([E("I1", "intrusion-set", "APT1", quote="APT Example"), E("I2", "intrusion-set", "APT10", quote="APT Example")])
    assert "near-duplicate" not in kinds(ir)


def test_typo_is_a_near_duplicate():
    ir = _ir([E("M1", "malware", "SALTREED", quote="APT Example"), E("M2", "malware", "SALTREAD", quote="APT Example")])
    assert "near-duplicate" in kinds(ir)


def test_duplicate_observable_after_refang_and_duplicate_relationship():
    ir = _ir([E("TA1", "threat-actor", "APT Example")],
             [O("D1", "domain-name", "evil.example"), O("D2", "domain-name", "evil[.]example")],
             [R("TA1", "related-to", "D1"), R("TA1", "related-to", "D1")])
    k = kinds(ir)
    assert "duplicate-observable" in k and "duplicate-relationship" in k


def test_value_type_location_cve_and_self_link():
    ir = _ir([E("L1", "location", "Somewhere", quote="APT Example"),
              E("V1", "vulnerability", "CVE-2099-1", quote="APT Example", props={"cve_id": "CVE-2099-1"}),
              E("TA1", "threat-actor", "APT Example")],
             [O("IP1", "ipv4-addr", "evil.example", quote="evil.example")],
             [R("TA1", "related-to", "TA1")])
    k = kinds(ir)
    for expected in ("location-unplaced", "cve-format", "observable-type", "self-relationship", "bundle"):
        assert expected in k, expected


def test_evidence_missing_and_ungrounded():
    ir = _ir([E("T1", "tool", "Hermes Agent", quote=""), E("T2", "tool", "Qwen", quote="a sentence not in the report at all")])
    found = {f["kind"]: f for f in run_checks(ir, TEXT)}
    assert found["no-evidence"]["items"] == ["T1"]
    assert found["ungrounded"]["items"] == ["T2"]


def test_noisy_kinds_are_collapsed_and_informational():
    ir = _ir([E(f"T{i}", "tool", f"Tool {i}", props={"tool_types": ["AI model"]}) for i in range(8)])
    found = run_checks(ir, TEXT)
    iso = [f for f in found if f["kind"] == "isolated"]
    vocab = [f for f in found if f["kind"] == "off-vocabulary"]
    assert len(iso) == 1 and len(iso[0]["items"]) == 8 and iso[0]["severity"] == "info"
    assert len(vocab) == 1 and vocab[0]["severity"] == "info"


def test_warnings_come_first():
    ir = _ir([E("T1", "tool", "Hermes Agent", quote="")])
    sev = [f["severity"] for f in run_checks(ir, TEXT)]
    assert sev == sorted(sev, key=lambda s: s != "warning")


def test_report_details_checks():
    ir = _ir([E("TA1", "threat-actor", "APT Example")])
    assert "report-title" in kinds(ir)
    ir.report.title = "A title"
    ir.report.published = "March 12th"
    found = {f["kind"]: f for f in run_checks(ir, TEXT)}
    assert "report-title" not in found and found["report-date"]["severity"] == "warning"
    ir.report.published = "2026-03-12"
    assert "report-date" not in kinds(ir)


def test_cve_id_is_taken_from_a_cve_shaped_name():
    import json
    from stix_generator.construction.builder import build_bundle
    bundle, _ = build_bundle(_ir([E("V1", "vulnerability", "CVE-2099-21455")]))
    vuln = next(o for o in json.loads(bundle.serialize())["objects"] if o["type"] == "vulnerability")
    assert vuln["external_references"] == [{"source_name": "cve", "external_id": "CVE-2099-21455"}]
