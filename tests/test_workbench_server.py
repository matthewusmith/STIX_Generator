"""Workbench server tests. Everything runs against a temp data folder with a stubbed
extractor, so no API calls are made and the repo's data/ is never touched."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from stix_generator.extraction.extractor import RefusalError
from stix_generator.extraction.schema import ExtractionResult
from stix_generator.workbench.server import create_app, safe_stem

REPORT = (
    "APT Example used the Hermes Agent framework to scan targets.\n\n"
    "Hermes Agent contacted api.example[.]com to reach the model.\n\n"
    "The actor targeted CVE-2024-0001 on exposed hosts."
)

IR = {
    "report": {"title": "Example Report", "published": "2026-01-15"},
    "entities": [
        {"local_id": "TA1", "type": "threat-actor", "name": "APT Example", "description": "An actor.",
         "evidence_quote": "APT Example used the Hermes Agent framework"},
        {"local_id": "TOOL1", "type": "tool", "name": "Hermes Agent", "description": "Agent framework.",
         "evidence_quote": "Hermes Agent framework to scan targets"},
        {"local_id": "VULN1", "type": "vulnerability", "name": "CVE-2024-0001", "description": "A CVE.",
         "properties": {"cve_id": "CVE-2024-0001"}, "evidence_quote": "paraphrase not in the text"},
    ],
    "observables": [
        {"local_id": "DOM1", "observable_type": "domain-name", "value": "api.example.com",
         "evidence_quote": "contacted api.example[.]com"},
    ],
    "relationships": [
        {"source_local_id": "TA1", "relationship_type": "uses", "target_local_id": "TOOL1",
         "evidence_quote": "APT Example used the Hermes Agent framework", "verdict": "supported"},
        {"source_local_id": "TOOL1", "relationship_type": "communicates-with", "target_local_id": "DOM1",
         "evidence_quote": "Hermes Agent contacted api.example[.]com", "verdict": "supported"},
    ],
}


def fake_extract(text, model, enable_critic, enable_verifier):
    return ExtractionResult.model_validate(IR), ["[2] TA1 -exploits-> VULN1: unsupported; dropped."]


def refusing_extract(text, model, enable_critic, enable_verifier):
    raise RefusalError("pass A: the model declined the request (category=cyber)")


def truncating_extract(text, model, enable_critic, enable_verifier):
    raise RuntimeError("pass A: truncated at 32000 output tokens on every attempt.")


def _client(tmp_path, extract_fn=fake_extract):
    return TestClient(create_app(tmp_path / "data", extract_fn=extract_fn, model="test-model"))


def _wait(client, run_id, until=("ready", "failed"), timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        detail = client.get(f"/api/runs/{run_id}").json()
        if detail["status"] in until:
            return detail
        time.sleep(0.05)
    raise AssertionError(f"run {run_id} stuck at {detail['status']}")


def _upload(client, name="example report.txt", body=REPORT, **form):
    return client.post("/api/runs", files={"file": (name, body.encode(), "text/plain")}, data=form)


def test_health_and_ui(tmp_path):
    client = _client(tmp_path)
    assert client.get("/api/health").json() == {"ok": True, "model": "test-model", "stale": False, "features": ["manual"]}
    page = client.get("/")
    assert page.status_code == 200 and "STIX" in page.text


def test_upload_runs_pipeline_to_ready(tmp_path):
    client = _client(tmp_path)
    r = _upload(client, critic="true", verifier="false")
    assert r.status_code == 200
    detail = _wait(client, r.json()["run_id"])

    assert detail["status"] == "ready", detail["failure"]
    assert detail["model"] == "test-model" and detail["critic"] is True and detail["verifier"] is False
    assert detail["counts"] == {"entities": 3, "observables": 1, "relationships": 2}
    assert detail["validation"]["is_valid"], detail["validation"]["errors"]
    grounded = {e["local_id"]: e["grounding_status"] for e in detail["extraction"]["entities"]}
    assert grounded == {"TA1": "verified", "TOOL1": "verified", "VULN1": "unverified"}
    assert any("unsupported; dropped" in w for w in detail["warnings"])
    assert any("VULN1" in w for w in detail["warnings"]), "grounding warnings are included"
    assert detail["golden_exists"] is False

    assert client.get(f"/api/runs/{detail['run_id']}/text").json()["text"] == REPORT
    data = tmp_path / "data"
    assert (data / "reports" / "example report.txt").exists()
    assert (data / "output" / "example report.json").exists()
    assert (data / "output" / "example report.extraction.json").exists()

    runs = client.get("/api/runs").json()["runs"]
    assert [r["run_id"] for r in runs] == [detail["run_id"]]


def test_rejects_unsupported_format_before_any_work(tmp_path):
    client = _client(tmp_path)
    r = _upload(client, name="notes.docx")
    assert r.status_code == 400
    assert r.json()["detail"]["code"] == "rejected"
    assert client.get("/api/runs").json()["runs"] == []


@pytest.mark.parametrize("fn, code", [(refusing_extract, "refused"), (truncating_extract, "truncated")])
def test_failures_are_classified(tmp_path, fn, code):
    client = _client(tmp_path, fn)
    detail = _wait(client, _upload(client).json()["run_id"])
    assert detail["status"] == "failed"
    assert detail["failure"]["code"] == code
    assert detail["extraction"] is None


def test_edit_regrounds_rebuilds_and_keeps_original(tmp_path):
    client = _client(tmp_path)
    run_id = _upload(client).json()["run_id"]
    _wait(client, run_id)

    edited = json.loads(json.dumps(IR))
    edited["entities"][2]["evidence_quote"] = "targeted CVE-2024-0001"
    edited["entities"][1]["type"] = "malware"
    edited["entities"][1]["properties"] = {"is_family": True}
    review = {"verdicts": {"TA1": "keep", "rel1": "drop"}, "edited": {"VULN1": True}}
    r = client.put(f"/api/runs/{run_id}/extraction", json={"extraction": edited, "review": review})
    assert r.status_code == 200, r.text
    body = r.json()
    assert {e["local_id"]: e["grounding_status"] for e in body["extraction"]["entities"]}["VULN1"] == "verified"
    assert body["validation"]["is_valid"], body["validation"]["errors"]

    detail = client.get(f"/api/runs/{run_id}").json()
    assert detail["review"] == review
    assert detail["extraction"]["entities"][1]["type"] == "malware"
    original = json.loads((tmp_path / "data" / "workbench" / run_id / "extraction.original.json").read_text())
    assert original["entities"][1]["type"] == "tool", "the model's output is never overwritten"


def test_bad_edit_is_rejected_with_reason(tmp_path):
    client = _client(tmp_path)
    run_id = _upload(client).json()["run_id"]
    _wait(client, run_id)
    bad = json.loads(json.dumps(IR))
    bad["relationships"][0]["target_local_id"] = "GONE"
    r = client.put(f"/api/runs/{run_id}/extraction", json={"extraction": bad})
    assert r.status_code == 422
    assert "GONE" in r.json()["detail"]


def test_golden_save_writes_and_backs_up(tmp_path):
    client = _client(tmp_path)
    run_id = _upload(client).json()["run_id"]
    _wait(client, run_id)
    gold = json.loads(json.dumps(IR))
    gold["entities"] = gold["entities"][:2]  # VULN1 dropped in review

    first = client.post(f"/api/runs/{run_id}/golden", json={"gold": gold}).json()
    assert first["path"] == "data/golden/example report.json" and first["backup"] is None
    second = client.post(f"/api/runs/{run_id}/golden", json={"gold": gold}).json()
    assert second["backup"] and second["backup"].endswith(".bak.json")

    golden_dir = tmp_path / "data" / "golden"
    saved = json.loads((golden_dir / "example report.json").read_text())
    assert [e["local_id"] for e in saved["entities"]] == ["TA1", "TOOL1"]
    assert (golden_dir / second["backup"]).exists()
    assert client.get(f"/api/runs/{run_id}").json()["golden_exists"] is True


def test_runs_survive_restart_and_interrupted_runs_fail(tmp_path):
    client = _client(tmp_path)
    run_id = _upload(client).json()["run_id"]
    _wait(client, run_id)
    meta_path = tmp_path / "data" / "workbench" / run_id / "meta.json"
    meta = json.loads(meta_path.read_text())
    meta["status"] = "extracting"
    meta_path.write_text(json.dumps(meta))

    restarted = _client(tmp_path)
    detail = restarted.get(f"/api/runs/{run_id}").json()
    assert detail["status"] == "failed" and detail["failure"]["code"] == "interrupted"


def test_submit_text_entry_point(tmp_path):
    client = _client(tmp_path)
    store = client.app.state.store
    meta = store.submit_text("db/report:42", REPORT)
    detail = _wait(client, meta["run_id"])
    assert detail["status"] == "ready"
    assert detail["filename"] == "report_42.txt"


def test_unknown_or_malformed_run_ids_404(tmp_path):
    client = _client(tmp_path)
    assert client.get("/api/runs/0123456789ab").status_code == 404
    assert client.get("/api/runs/..%2F..%2Fetc").status_code == 404


def test_safe_stem():
    assert safe_stem("../../evil.pdf") == "evil"
    assert safe_stem('a<b>:c?.txt') == "a_b__c_"
    assert safe_stem("...") == "report"


def test_blank_report_fails_before_extraction(tmp_path):
    calls = []

    def spy_extract(*args, **kwargs):
        calls.append(1)
        return fake_extract(*args, **kwargs)

    client = _client(tmp_path, spy_extract)
    detail = _wait(client, _upload(client, name="blank.txt", body="  \n\n ").json()["run_id"])
    assert detail["status"] == "failed" and detail["failure"]["code"] == "rejected"
    assert calls == [], "no API spend on a report with no text"


def test_health_reports_stale_code(tmp_path, monkeypatch):
    from stix_generator.workbench import server
    client = _client(tmp_path)
    assert client.get("/api/health").json()["stale"] is False
    started = client.app.state.code_at_start
    monkeypatch.setattr(server, "code_fingerprint", lambda: started + 60)  # a .py file changed after startup
    assert client.get("/api/health").json()["stale"] is True


# --- pre-save review ---------------------------------------------------------------

STUB_FLAGS = [
    {"kind": "mistyped", "explanation": "Hermes Agent is a framework.", "evidence_quote": "Hermes Agent framework",
     "items": [{"local_id": "TOOL1", "type": "tool", "label": "Hermes Agent"}], "relationships": [],
     "suggestion": {"action": "retype", "new_type": "malware", "merge_into": "", "new_verb": ""}},
    {"kind": "overstated-verb", "explanation": "x", "evidence_quote": "APT Example used",
     "items": [], "relationships": [{"source_local_id": "TA1", "relationship_type": "uses", "target_local_id": "TOOL1"}],
     "suggestion": {"action": "change-verb", "new_type": "", "merge_into": "", "new_verb": "related-to"}},
]


def _review_client(tmp_path, review_fn=None, calls=None):
    def stub_review(text, gold, model):
        if calls is not None:
            calls.append(gold)
        return {"flags": [dict(f) for f in STUB_FLAGS], "served_by": model, "usage": {"input_tokens": 1200, "output_tokens": 300}}
    client = TestClient(create_app(tmp_path / "data", extract_fn=fake_extract, model="test-model", review_fn=review_fn or stub_review))
    run_id = _upload(client).json()["run_id"]
    _wait(client, run_id)
    return client, run_id


def test_checks_endpoint_runs_on_the_posted_gold(tmp_path):
    client, run_id = _review_client(tmp_path)
    gold = json.loads(json.dumps(IR))
    gold["observables"].append(dict(gold["observables"][0], local_id="DOM2"))  # duplicate observable
    findings = client.post(f"/api/runs/{run_id}/checks", json={"gold": gold}).json()["findings"]
    kinds = [f["kind"] for f in findings]
    assert "duplicate-observable" in kinds
    assert "ungrounded" in kinds  # VULN1's paraphrased quote


def test_review_is_stored_and_returned(tmp_path):
    calls = []
    client, run_id = _review_client(tmp_path, calls=calls)
    assert client.get(f"/api/runs/{run_id}/review").json() == {"review": None, "running": False}
    out = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]
    assert len(out["flags"]) == 2 and all(f["status"] == "open" and f["flag_id"] for f in out["flags"])
    assert out["usage"]["input_tokens"] == 1200 and out["served_by"] == "test-model"
    assert calls and calls[0].entities[0].local_id == "TA1"  # the posted gold reached the reviewer
    again = client.get(f"/api/runs/{run_id}/review").json()["review"]
    assert again["review_id"] == out["review_id"]  # survives a page reload


def test_dismissed_flags_stay_dismissed_until_the_item_changes(tmp_path):
    client, run_id = _review_client(tmp_path)
    first = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]
    fid = first["flags"][0]["flag_id"]
    assert client.post(f"/api/runs/{run_id}/review/flags/{fid}", json={"status": "dismissed"}).json()["flag"]["status"] == "dismissed"
    second = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]
    assert len(second["flags"]) == 1 and second["suppressed"] == 1
    # the reviewer flags the same item again after it has changed type -> new key -> shown
    STUB_FLAGS[0]["items"][0]["type"] = "malware"
    try:
        third = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]
    finally:
        STUB_FLAGS[0]["items"][0]["type"] = "tool"
    assert len(third["flags"]) == 2


def test_gold_save_records_review_outcome(tmp_path):
    client, run_id = _review_client(tmp_path)
    review = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]
    a, b = (f["flag_id"] for f in review["flags"])
    client.post(f"/api/runs/{run_id}/review/flags/{a}", json={"status": "applied"})
    client.post(f"/api/runs/{run_id}/review/flags/{b}", json={"status": "dismissed"})
    client.post(f"/api/runs/{run_id}/golden", json={"gold": IR})
    log = json.loads((tmp_path / "data" / "workbench" / run_id / "review_log.json").read_text())
    save = log["gold_saves"][-1]
    assert save["model_review"] == review["review_id"]
    assert save["flags"] == {"open": 0, "applied": 1, "dismissed": 1}
    gold_file = json.loads((tmp_path / "data" / "golden" / "example report.json").read_text())
    assert set(gold_file) == {"report", "entities", "observables", "relationships"}  # stays plain IR


def test_only_one_review_in_flight(tmp_path):
    import threading
    started, release = threading.Event(), threading.Event()

    def slow_review(text, gold, model):
        started.set(); release.wait(5)
        return {"flags": [], "served_by": model, "usage": {}}

    client, run_id = _review_client(tmp_path, review_fn=slow_review)
    results = {}
    t = threading.Thread(target=lambda: results.setdefault("first", client.post(f"/api/runs/{run_id}/review", json={"gold": IR})))
    t.start(); started.wait(5)
    assert client.get(f"/api/runs/{run_id}/review").json()["running"] is True
    second = client.post(f"/api/runs/{run_id}/review", json={"gold": IR})
    release.set(); t.join(5)
    assert second.status_code == 409
    assert results["first"].status_code == 200


def test_review_refusal_is_reported(tmp_path):
    def refusing(text, gold, model):
        raise RefusalError("gold review: the model declined the request (category=cyber)")
    client, run_id = _review_client(tmp_path, review_fn=refusing)
    r = client.post(f"/api/runs/{run_id}/review", json={"gold": IR})
    assert r.status_code == 502 and "declined" in r.json()["detail"]
    assert client.get(f"/api/runs/{run_id}/review").json()["running"] is False


def test_failed_bundle_never_overwrites_output_with_empty_file(tmp_path, monkeypatch):
    from stix_generator.workbench import server

    def broken_build(extraction):
        raise ValueError("Unexpected properties for Vulnerability: (aliases).")

    monkeypatch.setattr(server, "build_bundle", broken_build)
    out_dir = tmp_path / "data" / "output"
    out_dir.mkdir(parents=True)
    (out_dir / "example report.json").write_text("previous bundle", encoding="utf-8")
    client = _client(tmp_path)
    detail = _wait(client, _upload(client).json()["run_id"])
    assert detail["status"] == "ready"
    assert "bundle could not be built" in detail["validation"]["errors"][0]
    assert (out_dir / "example report.json").read_text(encoding="utf-8") == "previous bundle"


def test_flag_quotes_are_checked_against_the_report(tmp_path):
    def quoting_review(text, gold, model):
        f = lambda q: {"kind": "missing", "explanation": "x", "evidence_quote": q, "items": [], "relationships": [],
                       "suggestion": {"action": "none", "new_type": "", "merge_into": "", "new_verb": ""}}
        return {"flags": [f("Hermes Agent contacted api.example[.]com"), f("words the report never says")],
                "served_by": model, "usage": {}}
    client, run_id = _review_client(tmp_path, review_fn=quoting_review)
    flags = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]["flags"]
    assert [f["quote_found"] for f in flags] == [True, False]


def test_dismissing_one_missing_flag_keeps_others(tmp_path):
    quotes = ["Hermes Agent contacted api.example[.]com"]

    def missing_review(text, gold, model):
        return {"flags": [{"kind": "missing", "explanation": "x", "evidence_quote": q, "items": [], "relationships": [],
                           "suggestion": {"action": "none", "new_type": "", "merge_into": "", "new_verb": ""}} for q in quotes],
                "served_by": model, "usage": {}}
    client, run_id = _review_client(tmp_path, review_fn=missing_review)
    first = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]["flags"]
    client.post(f"/api/runs/{run_id}/review/flags/{first[0]['flag_id']}", json={"status": "dismissed"})
    quotes.append("The actor targeted CVE-2024-0001 on exposed hosts")
    second = client.post(f"/api/runs/{run_id}/review", json={"gold": IR}).json()["review"]
    assert [f["evidence_quote"] for f in second["flags"]] == [quotes[1]] and second["suppressed"] == 1


def test_backfill_recovers_original_verbs_from_old_notes():
    from stix_generator.workbench.server import backfill_downgrades
    ir = ExtractionResult.model_validate({**json.loads(json.dumps(IR)), "relationships": [
        {"source_local_id": "TA1", "relationship_type": "uses", "target_local_id": "TOOL1", "verdict": "downgraded"},
        {"source_local_id": "TOOL1", "relationship_type": "communicates-with", "target_local_id": "DOM1", "verdict": "downgraded"},
        {"source_local_id": "TA1", "relationship_type": "targets", "target_local_id": "VULN1", "verdict": "supported"},
    ]})
    notes = ["[0] TA1 -owns-> TOOL1: downgraded to 'uses'.",
             "[4] TOOL1 -communicates-with-> DOM1: downgraded to 'communicates-with'.",
             "[2] TA1 -exploits-> VULN1: unsupported; dropped."]
    out = backfill_downgrades(ir, notes).relationships
    assert (out[0].verdict, out[0].original_relationship_type) == ("downgraded", "owns")
    assert (out[1].verdict, out[1].original_relationship_type) == ("supported", "")  # same-verb no-op
    assert out[2].verdict == "supported"


# --- manual runs (no model) --------------------------------------------------------------

def never_extract(*args, **kwargs):
    raise AssertionError("a manual run must never call the extractor")


def _manual(client, name="manual report.txt", body=REPORT):
    return client.post("/api/runs/manual", files={"file": (name, body.encode(), "text/plain")})


def test_manual_run_is_ready_at_once_with_no_model_and_no_output(tmp_path):
    client = _client(tmp_path, never_extract)
    r = _manual(client)
    assert r.status_code == 200 and r.json()["status"] == "ready"  # set up inline, not queued
    detail = client.get(f"/api/runs/{r.json()['run_id']}").json()
    assert detail["mode"] == "manual" and detail["model"] == ""
    assert detail["extraction"]["entities"] == [] and detail["extraction"]["relationships"] == []
    assert detail["validation"]["empty"] is True and detail["schema_errors"] == 0
    assert client.get(f"/api/runs/{detail['run_id']}/text").json()["text"] == REPORT
    assert not list((tmp_path / "data" / "output").glob("*")), "manual runs never write data/output"


def test_manual_run_does_not_wait_behind_an_extraction(tmp_path):
    import threading
    release = threading.Event()

    def slow_extract(text, model, enable_critic, enable_verifier):
        release.wait(10)
        return fake_extract(text, model, enable_critic, enable_verifier)

    client = _client(tmp_path, slow_extract)
    model_run = _upload(client).json()["run_id"]
    try:
        manual = _manual(client).json()
        assert manual["status"] == "ready"
        assert client.get(f"/api/runs/{model_run}").json()["status"] in ("queued", "loading", "extracting")
    finally:
        release.set()
    _wait(client, model_run)


def test_manual_run_builds_once_items_exist(tmp_path):
    client = _client(tmp_path, never_extract)
    run_id = _manual(client).json()["run_id"]
    ir = {"report": {"title": "Hand-built", "published": "2026-03-12"},
          "entities": [{"local_id": "E1", "type": "tool", "name": "Hermes Agent", "description": "",
                        "evidence_quote": "Hermes Agent framework"}],
          "observables": [{"local_id": "O1", "observable_type": "domain-name", "value": "api.example.com",
                           "evidence_quote": "api.example[.]com"}],
          "relationships": []}
    body = client.put(f"/api/runs/{run_id}/extraction", json={"extraction": ir}).json()
    assert body["validation"]["is_valid"], body["validation"]
    assert "empty" not in body["validation"]


def test_empty_gold_cannot_be_saved_or_reviewed(tmp_path):
    client = _client(tmp_path, never_extract)
    run_id = _manual(client).json()["run_id"]
    empty = {"report": {}, "entities": [], "observables": [], "relationships": []}
    r = client.post(f"/api/runs/{run_id}/golden", json={"gold": empty})
    assert r.status_code == 422 and "nothing to save" in r.json()["detail"]
    r = client.post(f"/api/runs/{run_id}/review", json={"gold": empty})
    assert r.status_code == 422 and "nothing to review" in r.json()["detail"]
    kinds = [f["kind"] for f in client.post(f"/api/runs/{run_id}/checks", json={"gold": empty}).json()["findings"]]
    assert kinds[0] == "empty"


def test_manual_rejects_bad_files_and_blank_reports(tmp_path):
    client = _client(tmp_path, never_extract)
    assert _manual(client, name="x.docx").status_code == 400
    r = _manual(client, name="blank.txt", body="   ")
    assert r.json()["status"] == "failed"
    assert client.get(f"/api/runs/{r.json()['run_id']}").json()["failure"]["code"] == "rejected"


def test_submit_text_can_start_a_manual_run(tmp_path):
    client = _client(tmp_path, never_extract)
    meta = client.app.state.store.submit_text("db report", REPORT, manual=True)
    assert meta["status"] == "ready" and meta["mode"] == "manual"
