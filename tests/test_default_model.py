"""STIX_GENERATOR_MODEL set in .env must change the default model.

Every entry point loads .env inside main(), after its imports, so the default has to be
read when main() runs, not when the extractor module is imported. These tests run each
entry point's real start-up path against a temporary .env and check the model it ends up
with. Nothing here calls the API."""

import os
import sys

import pytest
from dotenv import load_dotenv

from stix_generator.extraction import extractor

ENV_MODEL = "claude-test-model-from-dotenv"


@pytest.fixture
def dotenv_file(tmp_path, monkeypatch):
    """A .env that sets STIX_GENERATOR_MODEL, with the variable unset beforehand.
    load_dotenv writes straight into os.environ, so remove it again afterwards."""
    monkeypatch.delenv("STIX_GENERATOR_MODEL", raising=False)
    path = tmp_path / ".env"
    path.write_text(f"STIX_GENERATOR_MODEL={ENV_MODEL}\n", encoding="utf-8")
    yield path
    os.environ.pop("STIX_GENERATOR_MODEL", None)


def test_default_model_reads_the_environment_when_called(monkeypatch):
    monkeypatch.delenv("STIX_GENERATOR_MODEL", raising=False)
    assert extractor.default_model() == extractor.FALLBACK_MODEL
    monkeypatch.setenv("STIX_GENERATOR_MODEL", "claude-later")
    assert extractor.default_model() == "claude-later"
    monkeypatch.setenv("STIX_GENERATOR_MODEL", "  ")
    assert extractor.default_model() == extractor.FALLBACK_MODEL


def test_pipeline_cli_uses_model_from_dotenv(dotenv_file, monkeypatch):
    from stix_generator import pipeline

    seen = {}
    monkeypatch.setattr(pipeline, "load_dotenv", lambda *a, **k: load_dotenv(dotenv_file))
    monkeypatch.setattr(pipeline, "run", lambda report, out, model, **kw: seen.setdefault("model", model))
    monkeypatch.setattr(sys, "argv", ["pipeline", "report.txt"])
    pipeline.main()
    assert seen["model"] == ENV_MODEL


def test_evaluation_cli_uses_model_from_dotenv(dotenv_file, monkeypatch):
    from stix_generator.evaluation import __main__ as evaluation

    seen = {}

    def fake_extract(text, model, **kw):
        seen["model"] = model
        raise SystemExit(0)  # stop before scoring; only the model matters here

    monkeypatch.setattr(evaluation, "load_dotenv", lambda *a, **k: load_dotenv(dotenv_file))
    monkeypatch.setattr(evaluation, "load_report", lambda path: "report text")
    monkeypatch.setattr(evaluation, "extract", fake_extract)
    monkeypatch.setattr(sys, "argv", ["evaluation", "report.txt"])
    with pytest.raises(SystemExit):
        evaluation.main()
    assert seen["model"] == ENV_MODEL


def test_workbench_uses_model_from_dotenv(dotenv_file, monkeypatch):
    from stix_generator.workbench import __main__ as workbench

    seen = {}
    monkeypatch.setattr(workbench, "PROJECT_ROOT", dotenv_file.parent)
    monkeypatch.setattr(workbench, "create_app", lambda data, model: seen.setdefault("model", model))
    monkeypatch.setattr(workbench.uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setattr(sys, "argv", ["workbench"])
    workbench.main()
    assert seen["model"] == ENV_MODEL


def test_model_flag_still_wins_over_dotenv(dotenv_file, monkeypatch):
    from stix_generator import pipeline

    seen = {}
    monkeypatch.setattr(pipeline, "load_dotenv", lambda *a, **k: load_dotenv(dotenv_file))
    monkeypatch.setattr(pipeline, "run", lambda report, out, model, **kw: seen.setdefault("model", model))
    monkeypatch.setattr(sys, "argv", ["pipeline", "report.txt", "--model", "claude-from-flag"])
    pipeline.main()
    assert seen["model"] == "claude-from-flag"
