"""Model review of a human-corrected gold extraction: one call that *flags* likely problems.

The analyst is the authority on a gold file. This review never edits anything: it returns
flags (each tied to a verbatim quote from the report) that the analyst accepts or
dismisses in the Workbench. Deterministic problems (exact duplicates, ungrounded quotes,
invalid pairings) are left to stix_generator.review.checks; this call is for the
judgement calls those checks can't make: mis-typed entities, duplicates under different
names, evidence that doesn't support the claim, verbs stronger than the text, and a few
clearly stated items that are missing.

Uses the extractor's request loop (streaming, server-side refusal fallback, truncation and
schema retries) with its own system prompt and tool.
"""

from __future__ import annotations

from typing import Callable, Literal, get_args

from anthropic import Anthropic
from pydantic import BaseModel, Field

from stix_generator.extraction import extractor
from stix_generator.extraction.prompts import SYSTEM_PROMPT, report_block
from stix_generator.extraction.schema import EntityType, ExtractionResult, ObservableType, RELATIONSHIP_VERBS
from stix_generator.extraction.text_normalize import normalize_for_matching

REVIEW_TOOL_NAME = "record_review_flags"
MAX_FLAGS = 20
REVIEW_MAX_TOKENS = 16000

FlagKind = Literal["mistyped", "duplicate", "unsupported", "overstated-verb", "missing", "other"]
FlagAction = Literal["retype", "merge", "change-verb", "drop", "none"]


def _section(start: str, end: str) -> str:
    """A slice of the extraction system prompt, so the reviewer judges types and pairings
    by exactly the definitions the extractor was given (one source of truth)."""
    i = SYSTEM_PROMPT.index(start)
    return SYSTEM_PROMPT[i:SYSTEM_PROMPT.index(end, i)].strip()


TYPE_GUIDE = _section("## Entity types", "## Report metadata")
PAIRING_GUIDE = _section("## Relationships (pass B)", "## Verification (pass C)")

REVIEW_SYSTEM_PROMPT = f"""You are a senior cyber threat intelligence analyst doing a final check of a \
colleague's corrected extraction before it is saved as a gold-standard answer key. The extraction lists \
entities, observables and relationships drawn from the threat report you are given.

## Your role

The analyst who corrected this extraction is the authority. Their choices stand unless the report \
clearly contradicts them. You do not edit anything: you raise flags, and the analyst decides on each one. \
A flag the analyst has to dismiss costs their time, so raise only problems you are confident about, \
and never restate a choice the analyst plausibly made on purpose.

Flag only these kinds of problem:
- `mistyped`: an item filed under the wrong type by the definitions below (e.g. legitimate software \
filed as malware, a vendor's tracking name for a group filed as threat-actor, a technique filed as \
threat-actor). Suggest `retype` with the correct type.
- `duplicate`: two items that are the same real-world thing under different names. Suggest `merge`, \
naming which one to keep.
- `unsupported`: an item or relationship the report does not actually support. Suggest `drop`.
- `overstated-verb`: a relationship whose verb claims more than the report says (e.g. `exploits` where \
the report only says the actor targeted the flaw, or attribution stated with certainty where the \
report hedges). Suggest `change-verb` with the verb the text supports.
- `missing`: something the report clearly and specifically states that is absent from the extraction. \
At most 5 of these, only for important items, with action `none`.
- `other`: a clear factual error not covered above (e.g. a wrong CVSS score), with action `none`.

Do not flag: evidence quotes that are merely paraphrased, wording or description style, exact-duplicate \
names, or relationships STIX rewrites automatically. Those are checked separately.

## Rules for every flag

- `evidence_quote` must be copied verbatim from the report (25 words or fewer) and must show why the \
flag is right. If you can't quote the report in support, don't raise the flag.
- Refer to entities and observables by their ID (e.g. `TA1`, `IP2`) and to relationships by their \
`R` number (e.g. `R7`), exactly as listed in the extraction.
- `explanation`: one or two plain sentences an analyst can check quickly.
- Raise at most {MAX_FLAGS} flags, most important first. If the extraction is sound, return an empty list.

## Type definitions the extraction follows

{TYPE_GUIDE}

{PAIRING_GUIDE}
"""


class Suggestion(BaseModel):
    action: FlagAction
    new_type: str = Field(default="", description="For retype: the correct entity or observable type.")
    merge_into: str = Field(default="", description="For merge: the ID of the item to keep.")
    new_verb: str = Field(default="", description="For change-verb: the verb the report supports.")


class Flag(BaseModel):
    kind: FlagKind
    items: list[str] = Field(default_factory=list, description="IDs of the items or R-numbers of the relationships concerned.")
    explanation: str
    evidence_quote: str
    suggestion: Suggestion


class ReviewResult(BaseModel):
    flags: list[Flag] = Field(default_factory=list)


def review_tool_schema() -> dict:
    schema = ReviewResult.model_json_schema()
    return {
        "name": REVIEW_TOOL_NAME,
        "description": "Record your review flags for the analyst. An empty list means the extraction is sound.",
        "input_schema": schema,
    }


def roster(gold: ExtractionResult) -> str:
    """The extraction as the reviewer sees it: one line per item, R-numbered relationships."""
    lines = ["Entities (ID | type | name | aliases | evidence):"]
    for e in gold.entities:
        lines.append(f"{e.local_id} | {e.type} | {e.name} | {', '.join(e.aliases) or '-'} | {e.evidence_quote or '-'}")
    lines.append("\nObservables (ID | type | value | evidence):")
    for o in gold.observables:
        lines.append(f"{o.local_id} | {o.observable_type} | {o.value} | {o.evidence_quote or '-'}")
    lines.append("\nRelationships (R-number | source -verb-> target | evidence):")
    for i, r in enumerate(gold.relationships):
        lines.append(f"R{i} | {r.source_local_id} -{r.relationship_type}-> {r.target_local_id} | {r.evidence_quote or '-'}")
    return "\n".join(lines)


def flag_parser(gold: ExtractionResult) -> Callable[[dict], ReviewResult]:
    """Validates flags against this extraction; any error goes back to the model to fix."""
    ids = {x.local_id for x in [*gold.entities, *gold.observables]}
    n_rels = len(gold.relationships)
    entity_types, observable_types = set(get_args(EntityType)), set(get_args(ObservableType))
    observable_ids = {o.local_id for o in gold.observables}

    def parse(payload: dict) -> ReviewResult:
        result = ReviewResult.model_validate(payload)
        problems = []
        for n, f in enumerate(result.flags):
            for ref in f.items:
                if ref in ids:
                    continue
                if ref.startswith("R") and ref[1:].isdigit() and int(ref[1:]) < n_rels:
                    continue
                problems.append(f"flag {n}: unknown item '{ref}'")
            act = f.suggestion
            if not f.evidence_quote.strip():
                problems.append(f"flag {n}: evidence_quote is required")
            if act.action == "retype":
                valid = observable_types if f.items and f.items[0] in observable_ids else entity_types
                if len(f.items) != 1 or act.new_type not in valid:
                    problems.append(f"flag {n}: retype needs exactly one item and new_type from {sorted(valid)}")
            if act.action == "merge" and (len(f.items) != 2 or act.merge_into not in f.items or not all(i in ids for i in f.items)):
                problems.append(f"flag {n}: merge needs exactly two item IDs, with merge_into one of them")
            if act.action == "change-verb" and (len(f.items) != 1 or not f.items[0].startswith("R") or act.new_verb not in RELATIONSHIP_VERBS):
                problems.append(f"flag {n}: change-verb needs one R-number and new_verb from {RELATIONSHIP_VERBS}")
            if act.action == "drop" and not f.items:
                problems.append(f"flag {n}: drop needs at least one item")
        if len(result.flags) > MAX_FLAGS:
            problems.append(f"raise at most {MAX_FLAGS} flags; keep the most important")
        if problems:
            raise ValueError("; ".join(problems))
        return result

    return parse


def review_gold(
    report_text: str,
    gold: ExtractionResult,
    model: str | None = None,
) -> dict:
    """One model call. Returns {flags, served_by, usage}; flags reference relationships by
    their (source, verb, target) triple rather than list position. model defaults to
    extractor.default_model()."""
    model = model or extractor.default_model()
    client = Anthropic()
    tools = [review_tool_schema()]
    messages = [{"role": "user", "content": [
        report_block(report_text),
        {"type": "text", "text": "Here is the corrected extraction to review:\n\n" + roster(gold)
         + f"\n\nCall {REVIEW_TOOL_NAME} with your flags."},
    ]}]
    served: list[str] = []
    usage: list = []
    result, _ = extractor._request(
        client, model, tools, REVIEW_TOOL_NAME, messages, REVIEW_MAX_TOKENS, flag_parser(gold),
        "gold review", served, system=REVIEW_SYSTEM_PROMPT, usage=usage,
    )
    u = usage[-1] if usage else None
    return {
        "flags": [_resolve(f, gold) for f in result.flags],
        "served_by": served[-1].split(": ", 1)[1] if served else model,
        "usage": {
            "input_tokens": getattr(u, "input_tokens", 0) or 0,
            "output_tokens": getattr(u, "output_tokens", 0) or 0,
            "cache_read_input_tokens": getattr(u, "cache_read_input_tokens", 0) or 0,
        },
    }


def _resolve(flag: Flag, gold: ExtractionResult) -> dict:
    """Turns R-numbers into relationship triples, and snapshots each item's type and name
    so the UI can tell if it has changed since the review."""
    by_id = {x.local_id: x for x in [*gold.entities, *gold.observables]}
    items, rels = [], []
    for ref in flag.items:
        if ref in by_id:
            x = by_id[ref]
            items.append({"local_id": ref, "type": getattr(x, "type", None) or x.observable_type,
                          "label": getattr(x, "name", None) or x.value})
        else:
            r = gold.relationships[int(ref[1:])]
            rels.append({"source_local_id": r.source_local_id, "relationship_type": r.relationship_type,
                         "target_local_id": r.target_local_id})
    return {
        "kind": flag.kind,
        "explanation": flag.explanation,
        "evidence_quote": flag.evidence_quote,
        "items": items,
        "relationships": rels,
        "suggestion": flag.suggestion.model_dump(),
    }


def dismiss_key(flag: dict) -> str:
    """Identity of a flag for 'don't raise this again'. Includes each item's current type
    and each relationship's verb, so changing the item lets a fresh flag through."""
    parts = [f"{i['type']}:{i['label'].strip().lower()}" for i in flag["items"]]
    parts += [f"{r['source_local_id']}|{r['relationship_type']}|{r['target_local_id']}" for r in flag["relationships"]]
    if not parts:
        # Nothing to point at (e.g. a "missing" flag): the quote is what identifies it, so
        # dismissing one missing-item flag doesn't silence every future one.
        parts = ["quote:" + normalize_for_matching(flag.get("evidence_quote", ""))]
    return flag["kind"] + "::" + "||".join(sorted(parts))
