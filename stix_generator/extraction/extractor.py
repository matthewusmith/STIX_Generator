"""Calls Claude to turn raw report text into an ExtractionResult (the IR).

Three passes (see schema.py):
  A. entities + observables + report metadata      (optionally followed by a critic re-read)
  B. relationships over pass A's local_ids         (endpoints are schema enums)
  C. a verdict per relationship                    (supported / downgrade / unsupported)

All passes share the same tool list, system prompt, and cached report block so passes
B and C hit the prompt cache for everything up to the per-pass instruction.
"""

import os
from typing import Callable, TypeVar

from anthropic import Anthropic
from pydantic import BaseModel, ValidationError

from stix_generator.extraction.grounding import verify_grounding
from stix_generator.extraction.prompts import (
    CRITIC_INSTRUCTION,
    PASS_A_INSTRUCTION,
    SYSTEM_PROMPT,
    pass_b_instruction,
    pass_c_instruction,
    report_block,
)
from stix_generator.extraction.schema import (
    ENTITY_TOOL_NAME,
    RELATIONSHIP_TOOL_NAME,
    VERDICT_TOOL_NAME,
    EntityExtraction,
    ExtractedRelationship,
    ExtractionResult,
    VerificationResult,
    entity_tool_schema,
    relationship_parser,
    relationship_tool_schema,
    verdict_tool_schema,
)

FALLBACK_MODEL = "claude-opus-5"


def default_model() -> str:
    """The model to use when none is given: STIX_GENERATOR_MODEL, else FALLBACK_MODEL.

    Read when called, not when this module is imported: every entry point loads .env in
    main(), after its imports, so a value read at import time would never see .env."""
    return os.environ.get("STIX_GENERATOR_MODEL", "").strip() or FALLBACK_MODEL


# The default as it stood when this module was imported. Kept for code that imports it
# after loading .env itself (the walkthrough notebook); new code should call default_model().
DEFAULT_MODEL = default_model()
MAX_ATTEMPTS = 3
MAX_TOKENS_CEILING = 32000
# Thinking is on by default on Claude Opus 5 and max_tokens caps thinking + output
# together, so these leave headroom above what the tool call itself needs.
PASS_MAX_TOKENS = {"A": 16000, "B": 8000, "C": 8000}

# Opus 5's safety classifiers can decline benign threat-intel work (it reads like
# offensive security). With server-side fallbacks the API re-runs a declined request on
# the model Anthropic recommends for that refusal category (cyber -> Claude Opus 4.8)
# inside the same call, so a refusal costs a model switch rather than the whole run.
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class RefusalError(RuntimeError):
    """The model (and any server-side fallback) declined the request."""


T = TypeVar("T", bound=BaseModel)


def _usage_note(response) -> str:
    u = getattr(response, "usage", None)
    if u is None:
        return ""
    cached = getattr(u, "cache_read_input_tokens", 0) or 0
    return f"(in={u.input_tokens} cached={cached} out={u.output_tokens})"


def _last_fallback_index(content) -> int:
    indices = [i for i, block in enumerate(content) if block.type == "fallback"]
    return indices[-1] if indices else -1


def _after_fallback(content) -> list:
    """Blocks produced by the model that finished the turn. After a mid-output
    fallback, anything before the last `fallback` block came from the declined model."""
    return list(content[_last_fallback_index(content) + 1:])


_PRE_BOUNDARY_DROP = {"thinking", "redacted_thinking", "tool_use", "server_tool_use"}


def _echoable(content) -> list:
    """The assistant turn as it may be sent back. Per the server-side fallback rules,
    thinking and tool-call blocks before the final `fallback` block are omitted while
    the `fallback` block itself stays where it appeared."""
    boundary = _last_fallback_index(content)
    if boundary < 0:
        return list(content)
    kept = [b for b in content[:boundary] if b.type not in _PRE_BOUNDARY_DROP]
    return [*kept, *content[boundary:]]


def _served_by(response, requested: str) -> str | None:
    """The model that actually produced the response, if a fallback replaced the
    requested one; None when the requested model served it."""
    served = getattr(response, "model", None) or requested
    return served if served != requested else None


def _request(
    client: Anthropic,
    model: str,
    tools: list[dict],
    tool_name: str,
    messages: list[dict],
    max_tokens: int,
    parse: Callable[[dict], T],
    label: str,
    served: list[str] | None = None,
    system: str = SYSTEM_PROMPT,
    usage: list | None = None,
) -> tuple[T, str]:
    """Runs one logical request against `messages`, retrying on truncation or
    schema-validation failure. Appends the assistant turn to `messages` on success
    (so a caller can continue the conversation) and returns (parsed, tool_use_id).

    If `served` is given, a "<label>: <model>" note is appended to it whenever a
    server-side fallback model produced the response instead of `model`. `system`
    defaults to the extraction prompt; other callers (the gold review) pass their own.
    If `usage` is given, the successful response's usage object is appended to it."""
    current_max_tokens = max_tokens
    start_len = len(messages)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        # Streamed so a truncation retry at MAX_TOKENS_CEILING doesn't trip the SDK's
        # non-streaming timeout guard (it refuses large max_tokens without streaming).
        with client.beta.messages.stream(
            model=model,
            max_tokens=current_max_tokens,
            system=system,
            tools=tools,
            tool_choice={"type": "tool", "name": tool_name},
            messages=messages,
            betas=[FALLBACK_BETA],
            fallbacks="default",
        ) as stream:
            response = stream.get_final_message()

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            raise RefusalError(
                f"{label}: the model declined the request (category={category or 'unspecified'}) "
                "and no fallback model completed it."
            )

        fallback_model = _served_by(response, model)
        if fallback_model:
            print(f"      {label}: {model} declined; served by fallback {fallback_model}")
            if served is not None:
                served.append(f"{label}: {fallback_model}")

        # Checked before looking for the tool call: with thinking on, a truncated turn may
        # hold no tool_use block at all. And a truncated tool call can still be
        # syntactically valid JSON (a trailing array just never gets written and falls
        # back to its default), so a passing schema check proves nothing about completeness.
        if response.stop_reason == "max_tokens":
            if attempt == MAX_ATTEMPTS or current_max_tokens >= MAX_TOKENS_CEILING:
                raise RuntimeError(
                    f"{label}: truncated at {current_max_tokens} output tokens on every attempt. "
                    f"This report may need chunking, or raise MAX_TOKENS_CEILING in {__name__}."
                )
            current_max_tokens = min(current_max_tokens * 2, MAX_TOKENS_CEILING)
            print(f"      {label} attempt {attempt} truncated; retrying with max_tokens={current_max_tokens}...")
            del messages[start_len:]
            continue

        content = _after_fallback(response.content)
        tool_use_blocks = [block for block in content if block.type == "tool_use"]
        if not tool_use_blocks:
            raise RuntimeError(f"{label}: model did not call {tool_name}; stop_reason={response.stop_reason}")
        tool_use = tool_use_blocks[0]

        try:
            parsed = parse(tool_use.input)
        except (ValidationError, ValueError) as exc:
            if attempt == MAX_ATTEMPTS:
                raise
            print(f"      {label} attempt {attempt} failed schema validation, asking model to correct...")
            messages.append({"role": "assistant", "content": _echoable(response.content)})
            messages.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": tool_use.id,
                            "content": f"Your input did not match the required schema:\n{exc}\nCall {tool_name} again with corrected input.",
                            "is_error": True,
                        }
                    ],
                }
            )
            continue

        print(f"      {label} done {_usage_note(response)}")
        if usage is not None:
            usage.append(getattr(response, "usage", None))
        messages.append({"role": "assistant", "content": _echoable(response.content)})
        return parsed, tool_use.id

    raise RuntimeError("unreachable")


def _fresh_messages(report_text: str, instruction: str) -> list[dict]:
    return [{"role": "user", "content": [report_block(report_text), {"type": "text", "text": instruction}]}]


def apply_verdicts(
    relationships: list[ExtractedRelationship],
    verification: VerificationResult,
    names: dict[str, str] | None = None,
) -> tuple[list[ExtractedRelationship], list[str]]:
    """Pure function: applies pass C verdicts to pass B relationships. Unsupported ones are
    dropped, downgrades get the replacement verb (the proposed verb is kept in
    original_relationship_type), and the verifier's quote replaces the extractor's so
    grounding checks the judgement that actually kept the item. `names` maps local_ids to
    display names for the notes."""
    names = names or {}
    notes: list[str] = []
    by_index = {v.index: v for v in verification.verdicts}
    kept: list[ExtractedRelationship] = []

    def say(rel: ExtractedRelationship) -> str:
        src = names.get(rel.source_local_id, rel.source_local_id)
        tgt = names.get(rel.target_local_id, rel.target_local_id)
        return f"'{src}' {rel.relationship_type} '{tgt}'"

    for i, rel in enumerate(relationships):
        verdict = by_index.get(i)
        if verdict is None:
            notes.append(f"{say(rel)}: no verdict returned; kept unverified.")
            kept.append(rel)
            continue
        if verdict.verdict == "unsupported":
            notes.append(f"{say(rel)}: unsupported; dropped.")
            continue
        update = {"evidence_quote": verdict.evidence_quote}
        if verdict.verdict == "downgrade" and verdict.replacement_type != rel.relationship_type:
            notes.append(f"{say(rel)}: downgraded to '{verdict.replacement_type}'.")
            update["relationship_type"] = verdict.replacement_type
            update["original_relationship_type"] = rel.relationship_type
            update["verdict"] = "downgraded"
        else:
            # A "downgrade" to the very same verb changes nothing: it's a supported relationship.
            update["verdict"] = "supported"
        kept.append(rel.model_copy(update=update))
    return kept, notes


def extract(
    report_text: str,
    model: str | None = None,
    enable_critic: bool = False,
    enable_verifier: bool = True,
) -> tuple[ExtractionResult, list[str]]:
    """Returns (result, warnings). warnings holds pass C notes, a note for any pass a
    fallback model served, and grounding warnings.

    model defaults to default_model(). enable_critic adds one extra call after pass A that
    re-reads the entity draft. enable_verifier=False skips pass C (two-pass mode), useful
    for A/B measurement."""
    model = model or default_model()
    client = Anthropic()
    # Identical tool list on every call: tools are the first segment of the cache prefix,
    # so any per-pass difference here would defeat caching of the report block.
    tools = [entity_tool_schema(), relationship_tool_schema(), verdict_tool_schema()]
    served: list[str] = []

    # --- Pass A ---------------------------------------------------------------
    messages = _fresh_messages(report_text, PASS_A_INSTRUCTION)
    entities, tool_use_id = _request(
        client, model, tools, ENTITY_TOOL_NAME, messages, PASS_MAX_TOKENS["A"],
        EntityExtraction.model_validate, "pass A", served,
    )

    if enable_critic:
        messages.append(
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": tool_use_id, "content": "Draft recorded."},
                    {"type": "text", "text": CRITIC_INSTRUCTION},
                ],
            }
        )
        try:
            entities, _ = _request(
                client, model, tools, ENTITY_TOOL_NAME, messages, PASS_MAX_TOKENS["A"],
                EntityExtraction.model_validate, "critic", served,
            )
        except Exception as exc:  # noqa: BLE001
            # The critic is an additive check on an already-valid draft; its failure
            # shouldn't turn a successful extraction into a total one.
            print(f"      critic pass failed ({exc}); keeping pre-critic draft.")

    relationships: list[ExtractedRelationship] = []
    notes: list[str] = []

    # --- Pass B ---------------------------------------------------------------
    local_ids = entities.local_ids
    if local_ids:
        messages = _fresh_messages(report_text, pass_b_instruction(entities.entities, entities.observables))
        rel_result, _ = _request(
            client, model, tools, RELATIONSHIP_TOOL_NAME, messages, PASS_MAX_TOKENS["B"],
            relationship_parser(local_ids), "pass B", served,
        )
        relationships = rel_result.relationships

    # --- Pass C ---------------------------------------------------------------
    if relationships and enable_verifier:
        n = len(relationships)

        def parse_verdicts(payload: dict) -> VerificationResult:
            result = VerificationResult.model_validate(payload)
            bad = [v.index for v in result.verdicts if not 0 <= v.index < n]
            if bad:
                raise ValueError(f"verdict index(es) out of range 0..{n - 1}: {bad}")
            return result

        messages = _fresh_messages(
            report_text, pass_c_instruction(relationships, entities.entities, entities.observables)
        )
        verification, _ = _request(
            client, model, tools, VERDICT_TOOL_NAME, messages, PASS_MAX_TOKENS["C"], parse_verdicts, "pass C",
            served,
        )
        names = {e.local_id: e.name for e in entities.entities}
        names.update({o.local_id: o.value for o in entities.observables})
        relationships, notes = apply_verdicts(relationships, verification, names)

    result = ExtractionResult(
        report=entities.report,
        entities=entities.entities,
        observables=entities.observables,
        relationships=relationships,
    )
    result, grounding_warnings = verify_grounding(result, report_text)
    fallback_notes = [f"Fallback model served {entry} ({model} declined)." for entry in served]
    return result, [*fallback_notes, *notes, *grounding_warnings]
