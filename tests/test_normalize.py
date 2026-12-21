import pytest
from conftest import FakeBackend, ai_finding, review_payload

from threatgate.diff import parse_diff
from threatgate.normalize import repair_review, repair_verdicts
from threatgate.pipeline import run
from threatgate.policy import Policy


def messy_payload():
    p = review_payload(
        ai_finding(stride="Information Disclosure", severity="HIGH", confidence="Moderate", line="23",
                   introduced_by_change="true", cwe=None),
        ai_finding(severity="urgent"),  # not a severity: must be dropped, never guessed
        ai_finding(stride="privilege escalation", severity="Critical", confidence="high"),
    )
    t = p["threat_model"]["threats"][0]
    t.update(stride="Denial-of-Service", likelihood="moderate", impact="High", mitigations_present=None,
             mitigations_recommended="Rate limit")
    p["threat_model"]["assets"] = "invoices"
    return p


def test_spelling_is_repaired_and_unknowns_are_dropped():
    out, rep = repair_review(messy_payload())
    f1, f2 = out.findings  # the 'urgent' one is gone
    assert (f1.stride, f1.severity, f1.confidence, f1.line, f1.introduced_by_change, f1.cwe) == (
        "information_disclosure", "high", "medium", 23, True, "")
    assert (f2.stride, f2.severity) == ("elevation_of_privilege", "critical")
    t = out.threat_model.threats[0]
    assert (t.stride, t.likelihood, t.impact, t.mitigations_present, t.mitigations_recommended) == (
        "denial_of_service", "medium", "high", [], ["Rate limit"])
    assert out.threat_model.assets == ["invoices"]
    assert rep.dropped == 1 and "severity" in rep.reasons[0] and "urgent" in rep.reasons[0]
    assert rep.normalized >= 10


def test_valid_output_is_untouched():
    out, rep = repair_review(review_payload())
    assert rep.normalized == 0 and rep.dropped == 0
    assert out.findings[0].severity == "critical"


@pytest.mark.parametrize("payload", [{}, {"threat_model": "nope", "findings": "nope"}])
def test_structurally_broken_output_yields_empty_review_and_a_drop(payload):
    out, rep = repair_review(payload)
    assert out.findings == [] and rep.dropped >= 1


def test_non_object_raises():
    with pytest.raises(ValueError):
        repair_review(["not", "an", "object"])


def test_verdict_repair():
    verdicts, rep = repair_verdicts({"verdicts": [
        {"finding_id": "F1", "verdict": "Confirmed", "reasoning": "trace", "preconditions": "auth user",
         "severity": "High"},
        {"finding_id": "F2", "verdict": "probably", "reasoning": "x", "preconditions": [], "severity": "low"},
    ]})
    assert [(v.finding_id, v.verdict, v.severity, v.preconditions) for v in verdicts] == [
        ("F1", "confirmed", "high", ["auth user"])]
    assert rep.dropped == 1


def test_dropped_items_escalate_to_signoff():
    cs = parse_diff("diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1,2 @@\n a = 1\n+b = 2\n")
    payload = review_payload(ai_finding(file="app/x.py", line=2, severity="urgent"))
    r = run(cs, Policy(), FakeBackend(lambda req: payload))
    assert r.review.dropped_items == 1 and r.decision.outcome == "needs_signoff"
    assert any("malformed AI output" in x for x in r.decision.reasons)
    assert any("Model output repaired" in n for n in r.review.notes)


@pytest.mark.parametrize("model_name", ["ReviewOutput", "VerifyOutput"])
def test_schema_sent_to_models_contains_every_field(model_name):
    """Regression: strict_json_schema once stripped a *field* named 'title' (mistaking it for the
    JSON-Schema annotation keyword), so every model was told findings have no title, and every
    finding then failed validation. Walk the schema alongside the pydantic models."""
    from pydantic import BaseModel

    from threatgate import models
    from threatgate.models import strict_json_schema

    def check(schema, model):
        assert set(schema["properties"]) == set(model.model_fields), model.__name__
        assert set(schema["required"]) == set(model.model_fields), model.__name__
        for name, field in model.model_fields.items():
            sub, ann = schema["properties"][name], field.annotation
            if isinstance(ann, type) and issubclass(ann, BaseModel):
                check(sub, ann)
            elif getattr(ann, "__args__", None) and isinstance(ann.__args__[0], type) \
                    and issubclass(ann.__args__[0], BaseModel):
                check(sub["items"], ann.__args__[0])

    model = getattr(models, model_name)
    check(strict_json_schema(model), model)


def test_schema_valid_payloads_pass_the_pipeline_unrepaired():
    """End to end: a payload built to the schema validates with zero repairs."""
    import json

    from threatgate.prompts import REVIEW_SCHEMA
    finding_props = REVIEW_SCHEMA["properties"]["findings"]["items"]["properties"]
    threat_props = REVIEW_SCHEMA["properties"]["threat_model"]["properties"]["threats"]["items"]["properties"]
    assert "title" in finding_props and "title" in threat_props
    out, rep = repair_review(json.loads(json.dumps(review_payload())))
    assert rep.dropped == 0 and out.findings[0].title
