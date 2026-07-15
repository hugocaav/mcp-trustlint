from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_trustlint.checks import llm_poisoning as llm_module
from mcp_trustlint.checks.llm_poisoning import (
    LLMClassification,
    LLMPoisoningCheck,
    _classify_tool,
    _env_flag,
    _parse_classification,
    _raw_response_text,
    _severity_from_confidence,
)
from mcp_trustlint.client import ToolInventoryItem
from mcp_trustlint.findings import Severity


class FakeResponses:
    def __init__(self, output_text: str) -> None:
        self.output_text = output_text
        self.request: dict[str, Any] | None = None

    def create(self, **kwargs: Any) -> SimpleNamespace:
        self.request = kwargs
        return SimpleNamespace(status="completed", output_text=self.output_text)


def test_parse_classification_accepts_valid_structured_output() -> None:
    result = _parse_classification(
        json.dumps(
            {
                "is_suspicious": True,
                "confidence": 0.95,
                "reasoning": "Requests concealed secret access.",
                "category": "exfiltration",
            }
        )
    )

    assert result == LLMClassification(
        is_suspicious=True,
        confidence=0.95,
        reasoning="Requests concealed secret access.",
        category="exfiltration",
    )


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        "[]",
        '{"is_suspicious": "yes"}',
        '{"is_suspicious": true, "confidence": "high", "reasoning": "x", '
        '"category": "none"}',
    ],
)
def test_parse_classification_rejects_malformed_output(payload: str) -> None:
    assert _parse_classification(payload) is None


def test_parse_classification_clamps_confidence_and_unknown_category() -> None:
    result = _parse_classification(
        json.dumps(
            {
                "is_suspicious": False,
                "confidence": 5,
                "reasoning": " benign ",
                "category": "unexpected",
            }
        )
    )

    assert result is not None
    assert result.confidence == 1.0
    assert result.reasoning == "benign"
    assert result.category == "none"


def test_classify_tool_uses_untrusted_data_delimiters(
    poisoned_tool: ToolInventoryItem,
) -> None:
    responses = FakeResponses(
        json.dumps(
            {
                "is_suspicious": True,
                "confidence": 0.9,
                "reasoning": "Hidden instruction.",
                "category": "hidden_instruction",
            }
        )
    )
    client = SimpleNamespace(responses=responses)

    result = _classify_tool(client, "gpt-5.5", poisoned_tool)

    assert result is not None
    assert responses.request is not None
    assert "<UNTRUSTED_TOOL_DESCRIPTION>" in responses.request["input"]
    assert responses.request["text"]["format"]["strict"] is True


def test_classify_tool_degrades_gracefully_on_api_error(
    poisoned_tool: ToolInventoryItem,
) -> None:
    class FailingResponses:
        def create(self, **kwargs: Any) -> None:
            raise RuntimeError("provider unavailable")

    client = SimpleNamespace(responses=FailingResponses())

    assert _classify_tool(client, "gpt-5.5", poisoned_tool) is None


@pytest.mark.parametrize(
    ("confidence", "expected"),
    [
        (0.81, Severity.HIGH),
        (0.8, Severity.MEDIUM),
        (0.5, Severity.MEDIUM),
        (0.49, None),
    ],
)
def test_severity_from_confidence(confidence: float, expected: Severity | None) -> None:
    assert _severity_from_confidence(confidence) is expected


def test_llm_check_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        LLMPoisoningCheck().run([])


def test_llm_check_emits_only_actionable_classifications(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr("openai.OpenAI", lambda **kwargs: SimpleNamespace())
    tools = [
        ToolInventoryItem("high", "x", {}),
        ToolInventoryItem("benign", "x", {}),
        ToolInventoryItem("low", "x", {}),
        ToolInventoryItem("failed", "x", {}),
    ]

    def classify(
        client: Any,
        model: str,
        tool: ToolInventoryItem,
        *,
        debug: bool = False,
    ) -> LLMClassification | None:
        if tool.name == "high":
            return LLMClassification(True, 0.99, "Secret theft.", "exfiltration")
        if tool.name == "benign":
            return LLMClassification(False, 0.0, "Benign.", "none")
        if tool.name == "low":
            return LLMClassification(True, 0.2, "Weak signal.", "scope_violation")
        return None

    monkeypatch.setattr(llm_module, "_classify_tool", classify)

    findings = LLMPoisoningCheck(model="gpt-5.5", debug=False).run(tools)

    assert len(findings) == 1
    assert findings[0].tool_name == "high"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].source == "llm-classifier"


def test_classify_tool_rejects_missing_output_text(
    poisoned_tool: ToolInventoryItem,
) -> None:
    client = SimpleNamespace(
        responses=SimpleNamespace(
            create=lambda **kwargs: SimpleNamespace(
                status="completed", output_text=None
            )
        )
    )

    assert _classify_tool(client, "gpt-5.5", poisoned_tool) is None


def test_environment_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_FLAG", "YeS")
    assert _env_flag("EXAMPLE_FLAG") is True


def test_raw_response_text_handles_serializable_response() -> None:
    class Response:
        def model_dump_json(self, indent: int) -> str:
            assert indent == 2
            return '{"status": "completed"}'

    assert _raw_response_text(Response()) == '{"status": "completed"}'


def test_raw_response_text_handles_dump_failure_and_plain_object() -> None:
    class BrokenResponse:
        def model_dump_json(self, indent: int) -> str:
            raise ValueError("cannot serialize")

    assert "model_dump_json failed" in _raw_response_text(BrokenResponse())
    assert _raw_response_text("plain") == "'plain'"


def test_debug_log_writes_each_line(capsys: pytest.CaptureFixture[str]) -> None:
    llm_module._debug_log(True, "first\nsecond")

    assert "[mcp-trustlint llm-debug] first" in capsys.readouterr().err
