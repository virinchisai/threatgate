from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from threatgate.diff import ChangeSet, parse_diff
from threatgate.llm import JSONRequest, JSONResponse, LLMError

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "examples" / "risky-change.diff"


class FakeBackend:
    """Scripted LLM backend. ``handler`` maps a request to a payload dict (or raises LLMError)."""

    def __init__(self, handler: Callable[[JSONRequest], dict[str, Any]], model: str = "claude-opus-5-5",
                 served_by: str | None = None, input_budget_chars: int | None = None) -> None:
        self.handler = handler
        self.model = model
        self.input_budget_chars = input_budget_chars
        self.served_by = served_by or model
        self.requests: list[JSONRequest] = []

    def complete_json(self, req: JSONRequest) -> JSONResponse:
        self.requests.append(req)
        return JSONResponse(data=self.handler(req), model=self.served_by,
                            usage={"input_tokens": 1000, "output_tokens": 200})


def ai_finding(**overrides: Any) -> dict[str, Any]:
    f = {
        "title": "SQL injection in invoice search", "stride": "tampering", "severity": "critical", "confidence": "high",
        "file": "app/api.py", "line": 23, "cwe": "CWE-89", "description": "q is interpolated into SQL.",
        "attack_scenario": "GET /invoices/search?q=' UNION SELECT ...", "recommendation": "Use a bound parameter.",
        "introduced_by_change": True,
    }
    f.update(overrides)
    return f


def review_payload(*findings: dict[str, Any]) -> dict[str, Any]:
    return {
        "threat_model": {
            "change_summary": "Adds search and an LLM ops agent.", "security_relevant": True,
            "assets": ["invoices"], "entry_points": ["GET /invoices/search"],
            "trust_boundaries": ["internet -> API", "LLM output -> shell"], "data_flows_changed": [],
            "threats": [{
                "stride": "elevation_of_privilege", "title": "LLM output executed as shell",
                "component": "app/agent.py", "description": "x", "likelihood": "high", "impact": "high",
                "mitigations_present": [], "mitigations_recommended": ["Allow-list commands"],
            }],
        },
        "findings": list(findings) if findings else [ai_finding()],
        "questions_for_author": ["Is /ops/ask reachable from the internet?"],
    }


def scripted(review: dict[str, Any], verdicts: dict[str, str] | None = None,
             verify_error: bool = False) -> Callable[[JSONRequest], dict[str, Any]]:
    def handler(req: JSONRequest) -> dict[str, Any]:
        if req.purpose == "review":
            return review
        if verify_error:
            raise LLMError("verifier unavailable")
        ids = sorted(set(__import__("re").findall(r'"finding_id": "(F\d+)"', req.user)))
        return {"verdicts": [{"finding_id": i, "verdict": (verdicts or {}).get(i, "confirmed"),
                              "reasoning": "trace", "preconditions": [], "severity": "critical"} for i in ids]}
    return handler


@pytest.fixture
def example_changes() -> ChangeSet:
    return parse_diff(EXAMPLE.read_text())
