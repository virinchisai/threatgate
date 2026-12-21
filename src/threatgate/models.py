"""Data models: the schema Claude must answer in, and the internal finding record."""

from __future__ import annotations

import copy
import hashlib
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
Level = Literal["high", "medium", "low"]
Stride = Literal[
    "spoofing",
    "tampering",
    "repudiation",
    "information_disclosure",
    "denial_of_service",
    "elevation_of_privilege",
]
Tier = Literal["low", "medium", "high", "critical"]
Effort = Literal["low", "medium", "high", "xhigh", "max"]

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
TIER_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


# ---------------------------------------------------------------------------
# Schema Claude answers in (structured outputs). Keep every field required.
# ---------------------------------------------------------------------------

class AIThreat(BaseModel):
    stride: Stride
    title: str
    component: str = Field(description="Module, service or data store the threat applies to.")
    description: str
    likelihood: Level
    impact: Level
    mitigations_present: list[str] = Field(description="Controls already in the code that reduce this threat.")
    mitigations_recommended: list[str]


class ThreatModel(BaseModel):
    change_summary: str = Field(description="Two or three sentences on what the change does, security-wise.")
    security_relevant: bool
    assets: list[str] = Field(description="Data, credentials or capabilities the change touches.")
    entry_points: list[str] = Field(description="New or changed ways untrusted input reaches the code.")
    trust_boundaries: list[str] = Field(
        description="Boundaries crossed, e.g. 'internet -> API', 'LLM output -> shell'.")
    data_flows_changed: list[str]
    threats: list[AIThreat]


class AIFinding(BaseModel):
    title: str
    stride: Stride
    severity: Severity
    confidence: Confidence
    file: str = Field(description="Path exactly as it appears in the diff.")
    line: int = Field(description="Line number in the NEW version of the file; 0 if not line-specific.")
    cwe: str = Field(description="e.g. 'CWE-89', or '' if none fits.")
    description: str
    attack_scenario: str = Field(description="Concrete steps an attacker would take.")
    recommendation: str
    introduced_by_change: bool = Field(description="False when the issue pre-exists and is only visible in context.")


class ReviewOutput(BaseModel):
    threat_model: ThreatModel
    findings: list[AIFinding]
    questions_for_author: list[str]


Verification = Literal["unverified", "confirmed", "refuted", "uncertain", "not_applicable"]


class Verdict(BaseModel):
    finding_id: str
    verdict: Literal["confirmed", "refuted", "uncertain"]
    reasoning: str = Field(description="The source-to-sink trace that confirms it, or the specific reason it fails.")
    preconditions: list[str] = Field(
        description="What must be true for exploitation (e.g. 'endpoint is internet-facing').")
    severity: Severity = Field(description="Severity after verification.")


class VerifyOutput(BaseModel):
    verdicts: list[Verdict]


# ---------------------------------------------------------------------------
# Internal record that both the rule engine and the AI reviewer produce.
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    title: str
    stride: Stride
    severity: Severity
    confidence: Confidence
    file: str
    line: int = 0
    cwe: str = ""
    description: str = ""
    attack_scenario: str = ""
    recommendation: str = ""
    introduced_by_change: bool = True
    source: Literal["ai", "rule"] = "ai"
    rule_id: str = ""
    anchored: bool = True  # location verified against the diff
    snippet: str = ""  # the changed line, used for the fingerprint (redacted for secrets)
    suppressed_by: str | None = None
    verification: Verification = "unverified"
    verification_note: str = ""

    @property
    def fingerprint(self) -> str:
        key = "|".join([self.file, self.cwe or self.stride, self.rule_id, " ".join(self.snippet.split())])
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @classmethod
    def from_ai(cls, f: AIFinding) -> Finding:
        return cls(**f.model_dump(), source="ai")

    @classmethod
    def from_rule(cls, **kw: Any) -> Finding:
        return cls(source="rule", verification="not_applicable", **kw)


def strict_json_schema(model: type[BaseModel]) -> dict[str, Any]:
    """Pydantic JSON schema -> self-contained strict schema for structured outputs.

    Inlines $defs, sets additionalProperties: false and marks every property required.
    """
    raw = model.model_json_schema()
    defs = raw.pop("$defs", {})

    def walk(node: Any) -> Any:
        """Walk a *schema* node. Annotation keywords (``title``, ``default``) are dropped here, but
        ``properties`` is a mapping from field names to schemas: its keys are data, never keywords,
        so a field that happens to be called ``title`` must survive."""
        if isinstance(node, dict):
            if "$ref" in node:
                name = node["$ref"].split("/")[-1]
                return walk(copy.deepcopy(defs[name]))
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k in ("title", "default"):
                    continue
                out[k] = {name: walk(sub) for name, sub in v.items()} if k == "properties" else walk(v)
            if out.get("type") == "object" and "properties" in out:
                out["additionalProperties"] = False
                out["required"] = list(out["properties"].keys())
            return out
        if isinstance(node, list):
            return [walk(x) for x in node]
        return node

    schema: dict[str, Any] = walk(raw)
    return schema
