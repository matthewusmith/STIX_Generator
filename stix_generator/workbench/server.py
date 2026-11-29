"""Local web server for the STIX Workbench review UI.

Wraps the existing pipeline (load -> extract -> build -> validate) in the HTTP endpoints
the UI calls, and keeps each run on disk so a review survives a server restart:

    data/workbench/<run_id>/
        meta.json                  status, config, counts, failure
        text.txt                   report text as load_report() produced it
        extraction.original.json   the model's IR, never modified after the run
        extraction.json            the IR as edited in the UI
        review.json                keep/drop marks and edited flags from the UI
        notes.json                 pass C / fallback notes from extraction
        bundle.json, validation.json, build_warnings.json

A finished run also writes data/output/<stem>.json and <stem>.extraction.json, exactly
like `python -m stix_generator.pipeline`, so the CLI scoring tools work on it unchanged.

Runs execute one at a time on a single worker thread, so a second upload queues.
"""

from __future__ import annotations

import json
import re
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import ValidationError

from stix_generator.construction.builder import build_bundle, is_empty
from stix_generator.extraction.extractor import RefusalError, default_model, extract
from stix_generator.extraction.grounding import _grounding_reason, verify_grounding
from stix_generator.extraction.text_normalize import normalize_for_matching
from stix_generator.extraction.schema import ExtractionResult
from stix_generator.ingestion.loader import load_report
from stix_generator.review.checks import run_checks
from stix_generator.review.model_review import dismiss_key, review_gold
from stix_generator.validation.validator import validate_bundle

STATIC_HTML = Path(__file__).resolve().parent / "static" / "STIX Workbench.html"
PACKAGE_DIR = Path(__file__).resolve().parents[1]


def code_fingerprint() -> float:
    """Newest modification time of the server's own Python code. Python modules are loaded
    once at startup, so if this moves on after startup the running server is out of date
    (e.g. a new entity type was added) and must be restarted to accept edits that use it.
    The UI page is read from disk on every request, so it never goes stale this way."""
    return max((f.stat().st_mtime for f in PACKAGE_DIR.rglob("*.py")), default=0.0)
ALLOWED_SUFFIXES = {".pdf", ".txt", ".md"}
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
IN_FLIGHT = {"queued", "loading", "extracting", "building", "validating"}

ExtractFn = Callable[..., tuple[ExtractionResult, list[str]]]
ReviewFn = Callable[..., dict]


class EmptyReportError(ValueError):
    """The report loaded, but contained no text."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_stem(filename: str) -> str:
    """A filesystem-safe report name: no directories, no characters Windows rejects."""
    stem = Path(Path(filename).name).stem
    stem = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", stem).strip(" .")
    return stem or "report"


def _write_json(path: Path, data: Any) -> None:
    """Atomic write (temp file + rename). On Windows the rename fails with
    PermissionError while another thread has the target open for reading — the UI
    polls run metadata every few seconds — so retry briefly instead of failing."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    for attempt in range(40):
        try:
            tmp.replace(path)
            return
        except PermissionError:
            if attempt == 39:
                raise
            time.sleep(0.025)


def _read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _counts(extraction: ExtractionResult | None) -> dict:
    if extraction is None:
        return {"entities": 0, "observables": 0, "relationships": 0}
    return {
        "entities": len(extraction.entities),
        "observables": len(extraction.observables),
        "relationships": len(extraction.relationships),
    }


_OLD_DOWNGRADE_NOTE = re.compile(r"^\[\d+\] (\S+) -(\S+)-> (\S+): downgraded to '([^']+)'\.$")


def backfill_downgrades(extraction: ExtractionResult, notes: list[str]) -> ExtractionResult:
    """Runs extracted before original_relationship_type existed only recorded a downgrade's
    original verb in their notes ("[35] MAL2 -drops-> MAL1: downgraded to 'downloads'.").
    Recover it from there, and clear same-verb "downgrades", which changed nothing."""
    originals = {}
    for note in notes:
        m = _OLD_DOWNGRADE_NOTE.match(note)
        if m:
            src, orig, tgt, new = m.groups()
            originals[(src, new, tgt)] = orig
    rels = []
    for r in extraction.relationships:
        if r.verdict == "downgraded" and not r.original_relationship_type:
            orig = originals.get((r.source_local_id, r.relationship_type, r.target_local_id), "")
            if orig == r.relationship_type:
                r = r.model_copy(update={"verdict": "supported"})
            elif orig:
                r = r.model_copy(update={"original_relationship_type": orig})
        rels.append(r)
    return extraction.model_copy(update={"relationships": rels})


def _unverified(extraction: ExtractionResult) -> int:
    items = [*extraction.entities, *extraction.observables, *extraction.relationships]
    return sum(1 for item in items if item.grounding_status != "verified")


class RunStore:
    """All run state lives on disk under `root`; this class serializes access to it."""

    def __init__(self, data_root: Path, extract_fn: ExtractFn, model: str, review_fn: ReviewFn = review_gold):
        self.data_root = data_root
        self.root = data_root / "workbench"
        self.reports_dir = data_root / "reports"
        self.output_dir = data_root / "output"
        self.golden_dir = data_root / "golden"
        for d in (self.root, self.reports_dir, self.output_dir, self.golden_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.extract_fn = extract_fn
        self.review_fn = review_fn
        self.reviewing: set[str] = set()  # run_ids with a model review in flight
        self.model = model
        self.lock = threading.RLock()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="workbench-run")
        self._fail_interrupted_runs()

    # --- meta helpers ----------------------------------------------------------

    def run_dir(self, run_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{12}", run_id):
            raise HTTPException(404, detail="no such run")
        path = self.root / run_id
        if not path.is_dir():
            raise HTTPException(404, detail="no such run")
        return path

    def meta(self, run_id: str) -> dict:
        path = self.run_dir(run_id) / "meta.json"
        with self.lock:
            return _read_json(path)

    def _update_meta(self, run_id: str, **changes) -> dict:
        with self.lock:
            path = self.root / run_id / "meta.json"
            meta = _read_json(path)
            meta.update(changes)
            _write_json(path, meta)
            return meta

    def _fail_interrupted_runs(self) -> None:
        """A run still marked in-flight at startup was killed with the old server."""
        for meta_path in self.root.glob("*/meta.json"):
            meta = _read_json(meta_path)
            if meta.get("status") in IN_FLIGHT:
                meta["status"] = "failed"
                meta["failure"] = {"code": "interrupted", "detail": "server stopped before this run finished; submit it again"}
                _write_json(meta_path, meta)

    def list_runs(self) -> list[dict]:
        with self.lock:
            metas = [_read_json(p) for p in self.root.glob("*/meta.json")]
        return sorted(metas, key=lambda m: m.get("created", ""), reverse=True)

    def golden_path(self, stem: str) -> Path:
        return self.golden_dir / f"{stem}.json"

    # --- submission ------------------------------------------------------------

    def submit_file(self, filename: str, data: bytes, critic: bool, verifier: bool) -> dict:
        suffix = Path(filename).suffix.lower()
        if suffix not in ALLOWED_SUFFIXES:
            raise HTTPException(
                400, detail={"code": "rejected", "detail": f"Unsupported report format: {suffix or '(none)'} — use .pdf, .txt or .md"}
            )
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(400, detail={"code": "rejected", "detail": "file is larger than 50 MB"})
        stem = safe_stem(filename)
        report_path = self._unique_report_path(stem, suffix, data)
        report_path.write_bytes(data)
        return self._create_run(report_path.name, stem, critic, verifier, report_path=report_path)

    def submit_text(self, name: str, text: str, critic: bool = False, verifier: bool = True, manual: bool = False) -> dict:
        """Start a run from text already in memory — the entry point for reports that
        come from somewhere other than a file upload (e.g. a reports database)."""
        if not text.strip():
            raise HTTPException(400, detail={"code": "rejected", "detail": "report text is empty"})
        stem = safe_stem(name)
        report_path = self._unique_report_path(stem, ".txt", text.encode("utf-8"))
        report_path.write_text(text, encoding="utf-8")
        return self._create_run(report_path.name, stem, critic, verifier, report_path=report_path,
                                mode="manual" if manual else "model")

    def _unique_report_path(self, stem: str, suffix: str, data: bytes) -> Path:
        candidate = self.reports_dir / f"{stem}{suffix}"
        n = 2
        while candidate.exists() and candidate.read_bytes() != data:
            candidate = self.reports_dir / f"{stem}-{n}{suffix}"
            n += 1
        return candidate

    def _create_run(self, filename: str, stem: str, critic: bool, verifier: bool, report_path: Path,
                    mode: str = "model") -> dict:
        run_id = uuid.uuid4().hex[:12]
        run_dir = self.root / run_id
        run_dir.mkdir(parents=True)
        meta = {
            "run_id": run_id,
            "filename": filename,
            "stem": Path(filename).stem,
            "report_path": str(report_path),
            "status": "queued",
            "failure": None,
            "created": _now(),
            "finished": None,
            "mode": mode,
            "model": self.model if mode == "model" else "",
            "critic": critic,
            "verifier": verifier,
            "fallback_passes": [],
            "counts": _counts(None),
            "schema_errors": 0,
            "unverified": 0,
        }
        _write_json(run_dir / "meta.json", meta)
        if mode == "manual":
            # No model, nothing slow: set the run up right here rather than queueing it
            # behind an extraction that may take minutes.
            self._start_manual(run_id)
            return self.meta(run_id)
        self.executor.submit(self._execute, run_id)
        return meta

    def submit_manual_file(self, filename: str, data: bytes) -> dict:
        """A run with no model extraction: the report is loaded and the analyst builds the
        extraction by hand in the Workbench. No API call, no key needed."""
        suffix = Path(filename).suffix.lower()
        if suffix not in ALLOWED_SUFFIXES:
            raise HTTPException(
                400, detail={"code": "rejected", "detail": f"Unsupported report format: {suffix or '(none)'} — use .pdf, .txt or .md"}
            )
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(400, detail={"code": "rejected", "detail": "file is larger than 50 MB"})
        stem = safe_stem(filename)
        report_path = self._unique_report_path(stem, suffix, data)
        report_path.write_bytes(data)
        return self._create_run(report_path.name, stem, False, False, report_path=report_path, mode="manual")

    def _start_manual(self, run_id: str) -> None:
        run_dir = self.root / run_id
        meta = _read_json(run_dir / "meta.json")
        try:
            text = load_report(meta["report_path"])
            (run_dir / "text.txt").write_text(text, encoding="utf-8")
            if not text.strip():
                raise EmptyReportError("no text could be extracted from this report (empty file, or a scanned PDF with no text layer)")
            empty = ExtractionResult.model_validate({"entities": []})
            with self.lock:
                _write_json(run_dir / "notes.json", [])
                _write_json(run_dir / "extraction.original.json", empty.model_dump(mode="json"))
                _write_json(run_dir / "review.json", {"verdicts": {}, "edited": {}})
                self._rebuild(run_id, empty, text)
            # Deliberately nothing in data/output: an empty manual extraction must never
            # overwrite an earlier model run's output for the same report.
            self._update_meta(run_id, status="ready", finished=_now())
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            code = "rejected" if isinstance(exc, EmptyReportError) else "failed"
            self._update_meta(run_id, status="failed", failure={"code": code, "detail": str(exc)[:500]}, finished=_now())

    # --- execution -------------------------------------------------------------

    def _execute(self, run_id: str) -> None:
        run_dir = self.root / run_id
        with self.lock:
            meta = _read_json(run_dir / "meta.json")
        try:
            self._update_meta(run_id, status="loading")
            text = load_report(meta["report_path"])
            (run_dir / "text.txt").write_text(text, encoding="utf-8")
            if not text.strip():
                # Nothing for the model to read: an empty file, or a scanned PDF with no
                # text layer. Stop before spending anything on the API.
                raise EmptyReportError("no text could be extracted from this report (empty file, or a scanned PDF with no text layer)")

            self._update_meta(run_id, status="extracting")
            print(f"[workbench {run_id}] extracting {meta['filename']} with {self.model}")
            extraction, warnings = self.extract_fn(
                text, model=self.model, enable_critic=meta["critic"], enable_verifier=meta["verifier"]
            )
            # Grounding warnings are recomputed on every edit; keep only the ones that
            # can't be (pass C and fallback notes) so they aren't duplicated later.
            _, grounding = verify_grounding(extraction.model_copy(deep=True), text)
            notes = [w for w in warnings if w not in set(grounding)]
            fallback = [n for n in notes if n.startswith("Fallback model served")]
            self._update_meta(run_id, status="building", fallback_passes=fallback)
            with self.lock:
                _write_json(run_dir / "notes.json", notes)
                _write_json(run_dir / "extraction.original.json", extraction.model_dump(mode="json"))
                _write_json(run_dir / "review.json", {"verdicts": {}, "edited": {}})
                result = self._rebuild(run_id, extraction, text)  # writes extraction.json

            # Same artifacts the CLI pipeline writes, so CLI scoring works on UI runs.
            stem = meta["stem"]
            (self.output_dir / f"{stem}.extraction.json").write_text(
                extraction.model_dump_json(indent=2), encoding="utf-8"
            )
            if result["bundle_json"]:
                # Never replace an existing bundle with an empty file when this one didn't build.
                (self.output_dir / f"{stem}.json").write_text(result["bundle_json"], encoding="utf-8")

            self._update_meta(run_id, status="ready", finished=_now())
            print(f"[workbench {run_id}] ready: {_counts(extraction)}")
        except Exception as exc:  # noqa: BLE001 — every failure is reported to the UI
            traceback.print_exc()
            message = str(exc)
            if isinstance(exc, EmptyReportError):
                code = "rejected"
            elif isinstance(exc, RefusalError):
                code = "refused"
            elif "truncated" in message:
                code = "truncated"
            else:
                code = "failed"
            self._update_meta(run_id, status="failed", failure={"code": code, "detail": message[:500]}, finished=_now())

    def _rebuild(self, run_id: str, extraction: ExtractionResult, text: str) -> dict:
        """Grounding + bundle + schema validation for the current IR; persists the results
        and the run's summary counts. Returns the pieces the API responds with."""
        run_dir = self.root / run_id
        extraction, grounding = verify_grounding(extraction, text)
        if is_empty(extraction):
            # Nothing extracted yet (e.g. a new manual run): a state, not a build failure.
            bundle_json, build_warnings = "", []
            validation = {"is_valid": False, "errors": [], "warnings": [], "empty": True}
        else:
            try:
                bundle, build_warnings = build_bundle(extraction)
                bundle_json = bundle.serialize(pretty=True)
                validation = validate_bundle(bundle_json)
            except Exception as exc:  # noqa: BLE001 — a half-edited IR can fail to build
                bundle_json = ""
                build_warnings = []
                validation = {"is_valid": False, "errors": [f"bundle could not be built: {exc}"], "warnings": []}
        _write_json(run_dir / "extraction.json", extraction.model_dump(mode="json"))
        _write_json(run_dir / "validation.json", validation)
        _write_json(run_dir / "build_warnings.json", build_warnings)
        if bundle_json:
            (run_dir / "bundle.json").write_text(bundle_json, encoding="utf-8")
        self._update_meta(
            run_id,
            counts=_counts(extraction),
            schema_errors=len(validation["errors"]),
            unverified=_unverified(extraction),
        )
        notes = _read_json(run_dir / "notes.json", [])
        return {
            "extraction": extraction.model_dump(mode="json"),
            "warnings": [*notes, *grounding],
            "validation": validation,
            "build_warnings": build_warnings,
            "bundle_json": bundle_json,
        }

    # --- reads and edits ---------------------------------------------------------

    def detail(self, run_id: str) -> dict:
        run_dir = self.run_dir(run_id)
        meta = self.meta(run_id)
        body = {**meta, "extraction": None, "validation": None, "warnings": [], "build_warnings": [], "review": None}
        body["golden_exists"] = self.golden_path(meta["stem"]).exists()
        with self.lock:  # one consistent snapshot, never half of an in-progress save
            raw = _read_json(run_dir / "extraction.json")
            if raw is None:
                return body
            text = (run_dir / "text.txt").read_text(encoding="utf-8")
            notes = _read_json(run_dir / "notes.json", [])
            body["validation"] = _read_json(run_dir / "validation.json")
            body["build_warnings"] = _read_json(run_dir / "build_warnings.json", [])
            body["review"] = _read_json(run_dir / "review.json", {"verdicts": {}, "edited": {}})
        extraction = backfill_downgrades(ExtractionResult.model_validate(raw), notes)
        extraction, grounding = verify_grounding(extraction, text)
        body["extraction"] = extraction.model_dump(mode="json")
        body["warnings"] = [*notes, *grounding]
        return body

    def text(self, run_id: str) -> str:
        path = self.run_dir(run_id) / "text.txt"
        if not path.exists():
            raise HTTPException(404, detail="report text not loaded yet")
        return path.read_text(encoding="utf-8")

    def save_edit(self, run_id: str, payload: dict) -> dict:
        run_dir = self.run_dir(run_id)
        if self.meta(run_id)["status"] != "ready":
            raise HTTPException(409, detail="run is not ready for editing")
        try:
            extraction = ExtractionResult.model_validate(payload.get("extraction"))
        except ValidationError as exc:
            raise HTTPException(422, detail=f"edit rejected: {_short_validation_error(exc)}") from exc
        with self.lock:
            if isinstance(payload.get("review"), dict):
                review = payload["review"]
                _write_json(
                    run_dir / "review.json",
                    {"verdicts": dict(review.get("verdicts") or {}), "edited": dict(review.get("edited") or {})},
                )
            result = self._rebuild(run_id, extraction, (run_dir / "text.txt").read_text(encoding="utf-8"))
        result.pop("bundle_json")
        return {**result, "counts": _counts(extraction)}

    def save_golden(self, run_id: str, gold: dict) -> dict:
        meta = self.meta(run_id)
        if meta["status"] != "ready":
            raise HTTPException(409, detail="run is not ready")
        try:
            extraction = ExtractionResult.model_validate(gold)
        except ValidationError as exc:
            raise HTTPException(422, detail=f"gold IR rejected: {_short_validation_error(exc)}") from exc
        if is_empty(extraction):
            raise HTTPException(422, detail="nothing to save: the extraction has no entities or observables")
        path = self.golden_path(meta["stem"])
        backup = None
        with self.lock:
            if path.exists():
                # A gold file is hand-verified ground truth; never destroy one silently.
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                backup = path.with_name(f"{path.stem}.{stamp}.bak.json")
                path.replace(backup)
            path.write_text(extraction.model_dump_json(indent=2), encoding="utf-8")
        rel = path.relative_to(self.data_root.parent) if self.data_root.parent in path.parents else path
        self._record_gold_save(run_id, str(rel).replace("\\", "/"), backup.name if backup else None)
        return {
            "path": str(rel).replace("\\", "/"),
            "backup": str(backup.name) if backup else None,
            "counts": _counts(extraction),
        }


    # --- pre-save review -------------------------------------------------------------
    # review_log.json keeps every model review, what the analyst did with each flag, and a
    # summary at each gold save, so it's always possible to see how much the model
    # influenced a gold file. The gold file itself stays plain extraction format.

    def _gold_ir(self, gold: dict) -> ExtractionResult:
        try:
            return ExtractionResult.model_validate(gold)
        except ValidationError as exc:
            raise HTTPException(422, detail=f"gold IR rejected: {_short_validation_error(exc)}") from exc

    def _log_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "review_log.json"

    def review_log(self, run_id: str) -> dict:
        with self.lock:
            return _read_json(self._log_path(run_id), {"reviews": [], "dismissed_keys": [], "gold_saves": []})

    def _write_log(self, run_id: str, log: dict) -> None:
        with self.lock:
            _write_json(self._log_path(run_id), log)

    def checks(self, run_id: str, gold: dict) -> dict:
        extraction = self._gold_ir(gold)
        return {"findings": run_checks(extraction, self.text(run_id))}

    def latest_review(self, run_id: str) -> dict:
        log = self.review_log(run_id)
        return {"review": log["reviews"][-1] if log["reviews"] else None, "running": run_id in self.reviewing}

    def run_review(self, run_id: str, gold: dict) -> dict:
        if self.meta(run_id)["status"] != "ready":
            raise HTTPException(409, detail="run is not ready")
        extraction = self._gold_ir(gold)
        if is_empty(extraction):
            raise HTTPException(422, detail="nothing to review: the extraction has no entities or observables")
        text = self.text(run_id)
        with self.lock:
            if run_id in self.reviewing:
                raise HTTPException(409, detail="a review of this run is already in progress")
            self.reviewing.add(run_id)
        try:
            print(f"[workbench {run_id}] gold review with {self.model}")
            try:
                result = self.review_fn(text, extraction, model=self.model)
            except RefusalError as exc:
                raise HTTPException(502, detail=f"the model declined to review this report: {exc}") from exc
            except Exception as exc:  # noqa: BLE001 - reported to the UI, traceback to the terminal
                traceback.print_exc()
                raise HTTPException(502, detail=f"review failed: {str(exc)[:300]}") from exc
            log = self.review_log(run_id)
            dismissed = set(log["dismissed_keys"])
            normalized_text = normalize_for_matching(text)
            flags, suppressed = [], 0
            for f in result["flags"]:
                key = dismiss_key(f)
                if key in dismissed:
                    suppressed += 1
                    continue
                flags.append({**f, "flag_id": uuid.uuid4().hex[:10], "key": key, "status": "open", "decided_at": None,
                              # The reviewer is told to quote the report verbatim; check it did,
                              # with the same matcher used for extraction evidence.
                              "quote_found": _grounding_reason(f.get("evidence_quote", ""), normalized_text) is None})
            review = {
                "review_id": uuid.uuid4().hex[:10], "at": _now(), "model": self.model,
                "served_by": result.get("served_by", self.model), "usage": result.get("usage", {}),
                "flags": flags, "suppressed": suppressed,
            }
            log["reviews"].append(review)
            self._write_log(run_id, log)  # persisted the moment it arrives: a paid call is never lost
            print(f"[workbench {run_id}] review done: {len(flags)} flags "
                  f"({suppressed} previously dismissed) {review['usage']}")
            return {"review": review, "running": False}
        finally:
            with self.lock:
                self.reviewing.discard(run_id)

    def decide_flag(self, run_id: str, flag_id: str, status: str) -> dict:
        if status not in ("applied", "dismissed", "open"):
            raise HTTPException(400, detail="status must be applied, dismissed or open")
        with self.lock:
            log = self.review_log(run_id)
            for review in reversed(log["reviews"]):
                for f in review["flags"]:
                    if f["flag_id"] != flag_id:
                        continue
                    f["status"], f["decided_at"] = status, (_now() if status != "open" else None)
                    keys = set(log["dismissed_keys"])
                    if status == "dismissed":
                        keys.add(f["key"])
                    else:
                        keys.discard(f["key"])
                    log["dismissed_keys"] = sorted(keys)
                    self._write_log(run_id, log)
                    return {"flag": f}
        raise HTTPException(404, detail="no such flag")

    def _record_gold_save(self, run_id: str, path: str, backup: str | None) -> None:
        log = self.review_log(run_id)
        latest = log["reviews"][-1] if log["reviews"] else None
        counts = {"open": 0, "applied": 0, "dismissed": 0}
        for f in (latest or {}).get("flags", []):
            counts[f["status"]] = counts.get(f["status"], 0) + 1
        log["gold_saves"].append({
            "at": _now(), "path": path, "backup": backup,
            "model_review": latest["review_id"] if latest else None,
            "flags": counts,
        })
        self._write_log(run_id, log)


def _short_validation_error(exc: ValidationError) -> str:
    first = exc.errors()[0]
    where = ".".join(str(p) for p in first.get("loc", ()))
    return f"{where}: {first.get('msg')}" if where else str(first.get("msg"))


def create_app(
    data_root: Path, extract_fn: ExtractFn = extract, model: str | None = None, review_fn: ReviewFn = review_gold
) -> FastAPI:
    store = RunStore(data_root, extract_fn, model or default_model(), review_fn)
    app = FastAPI(title="STIX Workbench", docs_url=None, redoc_url=None)
    app.state.store = store
    app.state.code_at_start = code_fingerprint()

    @app.get("/")
    def index():
        if not STATIC_HTML.exists():
            raise HTTPException(500, detail=f"workbench UI missing at {STATIC_HTML}")
        return FileResponse(STATIC_HTML, media_type="text/html")

    @app.get("/api/health")
    def health():
        return {"ok": True, "model": store.model, "stale": code_fingerprint() > app.state.code_at_start,
                "features": ["manual"]}

    @app.get("/api/runs")
    def runs():
        return {"runs": store.list_runs()}

    @app.post("/api/runs")
    async def create_run(
        file: UploadFile = File(...),
        critic: str = Form("false"),
        verifier: str = Form("true"),
    ):
        data = await file.read()
        meta = store.submit_file(file.filename or "report", data, critic == "true", verifier != "false")
        return {"run_id": meta["run_id"], "status": meta["status"]}

    @app.post("/api/runs/manual")
    async def create_manual_run(file: UploadFile = File(...)):
        # A separate endpoint on purpose: a server too old to know manual runs answers 404
        # here, instead of treating the upload as an ordinary (paid) model run.
        data = await file.read()
        meta = store.submit_manual_file(file.filename or "report", data)
        return {"run_id": meta["run_id"], "status": meta["status"]}

    @app.get("/api/runs/{run_id}")
    def run_detail(run_id: str):
        return store.detail(run_id)

    @app.get("/api/runs/{run_id}/text")
    def run_text(run_id: str):
        return {"text": store.text(run_id)}

    @app.put("/api/runs/{run_id}/extraction")
    def put_extraction(run_id: str, payload: dict = Body(...)):
        return store.save_edit(run_id, payload)

    @app.post("/api/runs/{run_id}/golden")
    def post_golden(run_id: str, payload: dict = Body(...)):
        gold = payload.get("gold")
        if not isinstance(gold, dict):
            raise HTTPException(400, detail="body must be {\"gold\": <IR>}")
        return store.save_golden(run_id, gold)

    def _gold_from(payload: dict) -> dict:
        gold = payload.get("gold")
        if not isinstance(gold, dict):
            raise HTTPException(400, detail='body must be {"gold": <IR>}')
        return gold

    @app.post("/api/runs/{run_id}/checks")
    def post_checks(run_id: str, payload: dict = Body(...)):
        return store.checks(run_id, _gold_from(payload))

    @app.get("/api/runs/{run_id}/review")
    def get_review(run_id: str):
        return store.latest_review(run_id)

    @app.post("/api/runs/{run_id}/review")
    def post_review(run_id: str, payload: dict = Body(...)):
        return store.run_review(run_id, _gold_from(payload))

    @app.post("/api/runs/{run_id}/review/flags/{flag_id}")
    def post_flag(run_id: str, flag_id: str, payload: dict = Body(...)):
        return store.decide_flag(run_id, flag_id, str(payload.get("status", "")))

    return app
