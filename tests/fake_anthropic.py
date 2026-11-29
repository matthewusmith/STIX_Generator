"""A stand-in for anthropic.Anthropic that replays scripted tool_use responses, so the
three-pass orchestration can be exercised without network access or an API key.

Mirrors the one call shape the extractor uses: `client.beta.messages.stream(...)` as a
context manager whose `get_final_message()` returns the response."""

import copy
from types import SimpleNamespace


class _Stream:
    def __init__(self, response):
        self._response = response

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self._response


class FakeClient:
    def __init__(self, scripted: list[dict]):
        """scripted: list of dicts, one per API call in order. Keys:
        tool (str), input (dict), stop_reason (default 'end_turn'), cached (int),
        served_by (str: model name a fallback answered with; adds a leading
        `fallback` block and a declined partial tool_use before it),
        no_tool (bool: return no tool_use block, e.g. a refusal or thinking-only turn)."""
        self._scripted = list(scripted)
        self.calls: list[dict] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self._stream))

    def _stream(self, **kwargs):
        # Snapshot: the extractor mutates its messages list after the call returns.
        self.calls.append(copy.deepcopy(kwargs))
        if not self._scripted:
            raise AssertionError(f"unexpected API call #{len(self.calls)}: tool_choice={kwargs.get('tool_choice')}")
        step = self._scripted.pop(0)
        expected = kwargs["tool_choice"]["name"]
        assert step["tool"] == expected, f"call #{len(self.calls)} expected tool {expected}, script had {step['tool']}"

        content = []
        model = kwargs["model"]
        if step.get("served_by"):
            # A mid-output fallback: the declined model's partial, then the boundary.
            content.append(SimpleNamespace(type="thinking", thinking="", signature="sig"))
            content.append(SimpleNamespace(type="tool_use", id="toolu_declined", name=step["tool"], input={}))
            content.append(SimpleNamespace(type="fallback", **{"from": {"model": model}}, to={"model": step["served_by"]}))
            model = step["served_by"]
        if not step.get("no_tool"):
            content.append(
                SimpleNamespace(type="tool_use", id=f"toolu_{len(self.calls)}", name=step["tool"], input=step["input"])
            )
        usage = SimpleNamespace(input_tokens=100, output_tokens=50, cache_read_input_tokens=step.get("cached", 0))
        response = SimpleNamespace(
            content=content,
            stop_reason=step.get("stop_reason", "end_turn"),
            stop_details=SimpleNamespace(category=step.get("category")) if step.get("category") else None,
            usage=usage,
            model=model,
        )
        return _Stream(response)
