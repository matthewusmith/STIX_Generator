"""Deterministic pre-save checks on a gold extraction: instant, free, and repeatable.

Every check reuses the function the pipeline itself uses for that rule (grounding,
relationship pairing, vocab normalization, observable typing, bundle building and
validation), so a check can never disagree with what the builder will actually do.

Each finding names the items it's about by local_id and relationships by their
(source, verb, target) triple, so the UI can link straight to them even after edits
reorder the relationship list.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field

from stix_generator.construction.builder import (
    TYPES_WITH_ALIASES,
    _parse_datetime,
    _value_matches_type,
    build_bundle,
    is_empty,
)
from stix_generator.evaluation.scoring import NAME_MATCH_THRESHOLD, _name_similarity, _normalize_name
from stix_generator.extraction.grounding import verify_grounding
from stix_generator.extraction.schema import ExtractionResult
from stix_generator.extraction.text_normalize import normalize_for_matching
from stix_generator.stix.relationships import resolve_relationship
from stix_generator.stix.vocab import PROPERTY_VOCABS, normalize_vocab
from stix_generator.validation.validator import validate_bundle

NEAR_DUPLICATE_THRESHOLD = NAME_MATCH_THRESHOLD  # same bar the scorer uses to call two names a match
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class Finding:
    kind: str
    severity: str  # "warning": needs a look before saving; "info": worth knowing, often fine
    message: str
    items: list[str] = field(default_factory=list)
    relationships: list[dict] = field(default_factory=list)


def _triple(rel) -> dict:
    return {"source_local_id": rel.source_local_id, "relationship_type": rel.relationship_type,
            "target_local_id": rel.target_local_id}


def _label(item) -> str:
    return getattr(item, "name", None) or getattr(item, "value", "")


def _names(entity) -> list[str]:
    return [entity.name, *entity.aliases]


def _listing(labels: list[str], limit: int = 6) -> str:
    shown = ", ".join(labels[:limit])
    return shown + (f" and {len(labels) - limit} more" if len(labels) > limit else "")


def check_report_details(gold: ExtractionResult) -> list[Finding]:
    findings = []
    if not gold.report.title.strip():
        findings.append(Finding(
            "report-title", "info",
            "The report has no title, so the bundle will call it 'Untitled CTI report'. "
            "Set it with 'edit details' above the source text."))
    if gold.report.published.strip() and _parse_datetime(gold.report.published) is None:
        findings.append(Finding(
            "report-date", "warning",
            f"The publication date '{gold.report.published}' isn't a date the builder can read "
            "(use YYYY-MM-DD), so it would use today's date instead."))
    return findings


def check_bundle(gold: ExtractionResult) -> list[Finding]:
    if is_empty(gold):
        return [Finding("empty", "warning", "Nothing to save yet: the extraction has no entities or observables.")]
    try:
        bundle, _ = build_bundle(gold)
        result = validate_bundle(bundle.serialize())
    except Exception as exc:  # noqa: BLE001 — any build failure is exactly what we report
        return [Finding("bundle", "warning", f"The STIX bundle can't be built from this extraction: {exc}")]
    if not result["is_valid"]:
        return [Finding("bundle", "warning",
                        f"The STIX bundle fails schema validation: {'; '.join(result['errors'][:3])}")]
    return []


def check_duplicates(gold: ExtractionResult) -> list[Finding]:
    findings: list[Finding] = []
    ents = gold.entities
    for i, a in enumerate(ents):
        for b in ents[i + 1:]:
            names_a = {_normalize_name(n) for n in _names(a)} - {""}
            names_b = {_normalize_name(n) for n in _names(b)} - {""}
            shared = names_a & names_b
            if shared and a.type == b.type:
                findings.append(Finding(
                    "duplicate", "warning",
                    f"'{a.name}' and '{b.name}' are both {a.type}s sharing the name '{sorted(shared)[0]}'. "
                    "If they're the same thing, merge one into the other.",
                    items=[a.local_id, b.local_id]))
            elif shared:
                findings.append(Finding(
                    "same-name-different-type", "warning",
                    f"'{a.name}' ({a.type}) and '{b.name}' ({b.type}) share the name '{sorted(shared)[0]}'. "
                    "Either one is mis-typed and they should be merged, or they're genuinely different things.",
                    items=[a.local_id, b.local_id]))
            elif a.type == b.type and _name_similarity(_names(a), _names(b)) >= NEAR_DUPLICATE_THRESHOLD:
                findings.append(Finding(
                    "near-duplicate", "info",
                    f"'{a.name}' and '{b.name}' ({a.type}) have very similar names. Check they aren't the same thing.",
                    items=[a.local_id, b.local_id]))

    by_value: dict[str, list] = defaultdict(list)
    for o in gold.observables:
        by_value[normalize_for_matching(o.value).rstrip("/")].append(o)
    for value, group in by_value.items():
        if len(group) > 1:
            types = {o.observable_type for o in group}
            what = "the same type" if len(types) == 1 else "different types (" + ", ".join(sorted(types)) + ")"
            findings.append(Finding(
                "duplicate-observable", "warning",
                f"'{group[0].value}' appears {len(group)} times as an observable, with {what}. Keep one.",
                items=[o.local_id for o in group]))

    seen: dict[tuple, int] = defaultdict(int)
    for r in gold.relationships:
        seen[(r.source_local_id, r.relationship_type, r.target_local_id)] += 1
    names = {x.local_id: _label(x) for x in [*gold.entities, *gold.observables]}
    for (s, v, t), n in seen.items():
        if n > 1:
            findings.append(Finding(
                "duplicate-relationship", "warning",
                f"'{names[s]} {v} {names[t]}' is listed {n} times. Delete the extra copies.",
                relationships=[{"source_local_id": s, "relationship_type": v, "target_local_id": t}]))
    return findings


def check_relationships(gold: ExtractionResult) -> list[Finding]:
    findings: list[Finding] = []
    by_id = {x.local_id: x for x in [*gold.entities, *gold.observables]}
    type_of = {i: getattr(x, "type", None) or x.observable_type for i, x in by_id.items()}
    rewrites = []
    for r in gold.relationships:
        if r.source_local_id == r.target_local_id:
            findings.append(Finding(
                "self-relationship", "warning",
                f"'{_label(by_id[r.source_local_id])}' is linked to itself ({r.relationship_type}).",
                relationships=[_triple(r)]))
            continue
        emitted, note = resolve_relationship(type_of[r.source_local_id], r.relationship_type, type_of[r.target_local_id])
        if note:
            rewrites.append((r, emitted))
    if rewrites:
        examples = [f"{_label(by_id[r.source_local_id])} {r.relationship_type} → {emitted}" for r, emitted in rewrites]
        findings.append(Finding(
            "pairing-rewrite", "info",
            f"{len(rewrites)} relationship(s) use a verb STIX doesn't allow between those types, and the builder "
            f"will rewrite them: {_listing(examples, 4)}.",
            relationships=[_triple(r) for r, _ in rewrites]))
    return findings


def check_evidence(gold: ExtractionResult, report_text: str) -> list[Finding]:
    grounded, _ = verify_grounding(gold.model_copy(deep=True), report_text)
    findings: list[Finding] = []
    items = [*grounded.entities, *grounded.observables]
    missing = [x for x in items if not x.evidence_quote.strip()]
    missing_rels = [r for r in grounded.relationships if not r.evidence_quote.strip()]
    if missing or missing_rels:
        findings.append(Finding(
            "no-evidence", "warning",
            f"{len(missing) + len(missing_rels)} item(s) have no evidence quote, so nothing ties them to the report"
            + (f": {_listing([_label(x) for x in missing])}" if missing else "") + ".",
            items=[x.local_id for x in missing], relationships=[_triple(r) for r in missing_rels]))
    unground = [x for x in items if x.evidence_quote.strip() and x.grounding_status != "verified"]
    unground_rels = [r for r in grounded.relationships if r.evidence_quote.strip() and r.grounding_status != "verified"]
    if unground or unground_rels:
        findings.append(Finding(
            "ungrounded", "warning",
            f"{len(unground) + len(unground_rels)} evidence quote(s) can't be found in the report"
            + (f" ({_listing([_label(x) for x in unground])})" if unground else "")
            + ". They may be paraphrased; check each says what the report says.",
            items=[x.local_id for x in unground], relationships=[_triple(r) for r in unground_rels]))
    return findings


def check_values(gold: ExtractionResult) -> list[Finding]:
    findings: list[Finding] = []
    for o in gold.observables:
        if not _value_matches_type(o.observable_type, o.value.strip()):
            findings.append(Finding(
                "observable-type", "warning",
                f"'{o.value}' doesn't look like a valid {o.observable_type}. Pick the right type or fix the value.",
                items=[o.local_id]))
    off_vocab = []
    for e in gold.entities:
        props = e.properties or {}
        if e.type == "location" and not props.get("country") and not props.get("region"):
            findings.append(Finding(
                "location-unplaced", "warning",
                f"Location '{e.name}' has no country code or region, so the builder will leave it out of the bundle.",
                items=[e.local_id]))
        if e.type == "vulnerability":
            cve = props.get("cve_id") or (e.name if e.name.upper().startswith("CVE-") else "")
            if cve and not CVE_RE.match(cve):
                findings.append(Finding(
                    "cve-format", "warning",
                    f"'{cve}' isn't a valid CVE ID (CVE-YYYY-NNNN, at least four digits), and the bundle will fail "
                    "validation.",
                    items=[e.local_id]))
        for prop in PROPERTY_VOCABS:
            if prop in props and props[prop] not in (None, "", []):
                _, rejected = normalize_vocab(prop, props[prop], [], "")
                if rejected:
                    off_vocab.append((e, prop, rejected))
        if e.aliases and e.type not in TYPES_WITH_ALIASES:
            pass  # handled by the builder (moved into the description); not worth a finding
    if off_vocab:
        examples = [f"{e.name}: {prop} {', '.join(map(str, rej))}" for e, prop, rej in off_vocab]
        findings.append(Finding(
            "off-vocabulary", "info",
            f"{len(off_vocab)} value(s) aren't in STIX's standard lists and will be moved into the description: "
            f"{_listing(examples, 3)}.",
            items=sorted({e.local_id for e, _, _ in off_vocab})))
    return findings


def check_isolated(gold: ExtractionResult) -> list[Finding]:
    linked = {i for r in gold.relationships for i in (r.source_local_id, r.target_local_id)}
    lonely = [x for x in [*gold.entities, *gold.observables] if x.local_id not in linked]
    if not lonely:
        return []
    return [Finding(
        "isolated", "info",
        f"{len(lonely)} item(s) aren't linked to anything: {_listing([_label(x) for x in lonely])}. "
        "Often fine (a location, a victim sector); sometimes a missing relationship.",
        items=[x.local_id for x in lonely])]


def run_checks(gold: ExtractionResult, report_text: str) -> list[dict]:
    """All checks, warnings first. Returns plain dicts for the API."""
    findings = [
        *check_bundle(gold),
        *check_report_details(gold),
        *check_duplicates(gold),
        *check_values(gold),
        *check_relationships(gold),
        *check_evidence(gold, report_text),
        *check_isolated(gold),
    ]
    findings.sort(key=lambda f: f.severity != "warning")
    return [asdict(f) for f in findings]
