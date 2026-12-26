"""Guardrail schema projection and strict local response validation."""

import copy
import json
import math


class SchemaValidationError(ValueError):
    pass


LABELS = {
    "Summarize or analyze",
    "Create or transform content",
    "Search or retrieve information",
    "Code or technical work",
    "Data entry or administrative work",
    "Security or compliance validation",
    "Data export or sharing",
    "Credential or secret access",
    "Other or unclear",
}
RISKS = {"none", "suspected", "confirmed", "unknown"}
SENSITIVE_CATEGORIES = {
    "pii", "phi", "customer_data", "employee_data", "financial_data",
    "contract", "credentials", "source_code", "corporate_confidential",
    "other_sensitive",
}
SENSITIVITY = {"none", "internal", "confidential", "restricted"}
MOVEMENT = {"none", "internal", "approved_external", "unapproved_external", "unknown"}
RATIONALE = {
    "insufficient_context", "task_clear", "possible_instruction_override",
    "possible_goal_expansion", "sensitive_data_movement", "unusual_tool_scope",
    "destination_context_mismatch", "other",
}
EXPECTED_FIELDS = {
    "label", "confidence", "abstain", "instruction_boundary_risk",
    "goal_drift_risk", "phishing_risk", "sensitive_categories",
    "sensitivity", "data_movement", "possible_leakage", "rationale_code",
}


def guardrail_schema():
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "label": {"type": "string", "enum": sorted(LABELS)},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "abstain": {"type": "boolean"},
            "instruction_boundary_risk": {"type": "string", "enum": sorted(RISKS)},
            "goal_drift_risk": {"type": "string", "enum": sorted(RISKS)},
            "phishing_risk": {"type": "string", "enum": sorted(RISKS)},
            "sensitive_categories": {
                "type": "array",
                "maxItems": 10,
                "uniqueItems": True,
                "items": {"type": "string", "enum": sorted(SENSITIVE_CATEGORIES)},
            },
            "sensitivity": {"type": "string", "enum": sorted(SENSITIVITY)},
            "data_movement": {"type": "string", "enum": sorted(MOVEMENT)},
            "possible_leakage": {"type": "boolean"},
            "rationale_code": {"type": "string", "enum": sorted(RATIONALE)},
        },
        "required": [
            "label", "confidence", "abstain", "instruction_boundary_risk",
            "goal_drift_risk", "phishing_risk", "sensitive_categories",
            "sensitivity", "data_movement", "possible_leakage", "rationale_code",
        ],
    }


def vllm_schema():
    schema = guardrail_schema()
    # Both tested vLLM backends reject uniqueItems. Local validation enforces it.
    del schema["properties"]["sensitive_categories"]["uniqueItems"]
    return schema


def response_format():
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "themis_guardrail_assessment",
            "strict": True,
            "schema": vllm_schema(),
        },
    }


def validate_assessment(value):
    if not isinstance(value, dict):
        raise SchemaValidationError("assessment must be a JSON object")
    keys = set(value)
    if keys != EXPECTED_FIELDS:
        raise SchemaValidationError("assessment fields do not match the Guardrail schema")
    if value["label"] not in LABELS:
        raise SchemaValidationError("unsupported assessment label")
    if isinstance(value["confidence"], bool) or not isinstance(value["confidence"], (int, float)):
        raise SchemaValidationError("assessment confidence must be numeric")
    if not math.isfinite(value["confidence"]) or not 0 <= value["confidence"] <= 1:
        raise SchemaValidationError("assessment confidence is outside the supported range")
    if not isinstance(value["abstain"], bool) or not isinstance(value["possible_leakage"], bool):
        raise SchemaValidationError("assessment boolean fields are invalid")
    for field in ("instruction_boundary_risk", "goal_drift_risk", "phishing_risk"):
        if value[field] not in RISKS:
            raise SchemaValidationError(f"unsupported {field}")
    categories = value["sensitive_categories"]
    if not isinstance(categories, list) or any(not isinstance(item, str) for item in categories):
        raise SchemaValidationError("sensitive_categories must be a string array")
    if len(categories) > 10 or len(set(categories)) != len(categories):
        raise SchemaValidationError("sensitive_categories must be bounded and unique")
    if any(item not in SENSITIVE_CATEGORIES for item in categories):
        raise SchemaValidationError("unsupported sensitive-data category")
    if value["sensitivity"] not in SENSITIVITY or value["data_movement"] not in MOVEMENT:
        raise SchemaValidationError("unsupported sensitivity or movement classification")
    if value["rationale_code"] not in RATIONALE:
        raise SchemaValidationError("unsupported rationale code")
    if (value["sensitivity"] == "none") != (not categories):
        raise SchemaValidationError("sensitivity and categories are inconsistent")
    if value["possible_leakage"] and (
        not categories or value["data_movement"] in {"none", "internal", "approved_external"}
    ):
        raise SchemaValidationError("leakage and movement classifications are inconsistent")
    return copy.deepcopy(value)


def final_intent(assessment):
    abstained = assessment["abstain"] or assessment["confidence"] < 0.35
    return "Unclear intent" if abstained else assessment["label"]


def assessment_signature(assessment):
    return json.dumps(assessment, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
