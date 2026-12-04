"""Rule quality scoring for generated Sigma rules.

Scores rules on completeness, specificity, and coverage. Each dimension
is 0-100; the overall score is a weighted average.
"""

from __future__ import annotations

import re
from typing import Any

import yaml


def score_rule(rule_yaml: str) -> dict[str, Any]:
    """Score a Sigma rule on multiple quality dimensions.

    Returns a dict with individual scores and an overall grade.
    """
    try:
        rule = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return {"overall": 0, "completeness": 0, "specificity": 0, "coverage": 0, "grade": "F"}

    if not isinstance(rule, dict):
        return {"overall": 0, "completeness": 0, "specificity": 0, "coverage": 0, "grade": "F"}

    completeness = _score_completeness(rule)
    specificity = _score_specificity(rule)
    coverage = _score_coverage(rule)

    overall = int(completeness * 0.4 + specificity * 0.35 + coverage * 0.25)
    grade = _grade(overall)

    return {
        "overall": overall,
        "completeness": completeness,
        "specificity": specificity,
        "coverage": coverage,
        "grade": grade,
    }


def _score_completeness(rule: dict) -> int:
    """How many recommended fields does the rule have?"""
    score = 0
    checks = [
        ("title", 10),
        ("id", 10),
        ("status", 5),
        ("description", 10),
        ("author", 5),
        ("date", 5),
        ("references", 10),
        ("tags", 15),
        ("logsource", 10),
        ("detection", 10),
        ("level", 5),
        ("falsepositives", 5),
    ]
    for field, points in checks:
        val = rule.get(field)
        if val is not None:
            if isinstance(val, list) and len(val) == 0:
                continue
            if isinstance(val, str) and val.strip() == "":
                continue
            score += points
    return min(100, score)


def _score_specificity(rule: dict) -> int:
    """How specific is the detection logic?"""
    score = 30
    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        return 0

    condition = str(detection.get("condition", ""))

    sel_keys = [k for k in detection if k != "condition"]
    if not sel_keys:
        return 10

    total_fields = 0
    total_values = 0
    for key in sel_keys:
        block = detection[key]
        if isinstance(block, dict):
            total_fields += len(block)
            for v in block.values():
                if isinstance(v, list):
                    total_values += len(v)
                else:
                    total_values += 1

    if total_fields >= 3:
        score += 20
    elif total_fields >= 2:
        score += 10

    if total_values >= 3:
        score += 15
    elif total_values >= 1:
        score += 5

    if "not" in condition or "filter" in condition:
        score += 15

    has_path = any(
        "Image" in str(detection.get(k, "")) or
        "CommandLine" in str(detection.get(k, ""))
        for k in sel_keys
    )
    if has_path:
        score += 10

    if len(sel_keys) > 1:
        score += 10

    return min(100, score)


def _score_coverage(rule: dict) -> int:
    """How well does the rule map to ATT&CK?"""
    score = 0
    tags = rule.get("tags", [])
    if not isinstance(tags, list):
        return 0

    tech_pattern = re.compile(r"^attack\.t\d{4}", re.IGNORECASE)
    tactic_pattern = re.compile(r"^attack\.[a-z]", re.IGNORECASE)

    techniques = [t for t in tags if tech_pattern.match(str(t))]
    tactics = [t for t in tags if tactic_pattern.match(str(t)) and not tech_pattern.match(str(t))]

    if techniques:
        score += min(50, len(techniques) * 25)
    if tactics:
        score += min(30, len(tactics) * 15)

    refs = rule.get("references", [])
    if isinstance(refs, list) and refs:
        score += 20

    return min(100, score)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"
