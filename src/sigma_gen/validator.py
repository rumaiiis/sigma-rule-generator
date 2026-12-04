"""Validate generated Sigma rules for correctness."""

from __future__ import annotations

import re

import yaml

from sigma_gen.models import ValidationResult

REQUIRED_FIELDS = {"title", "id", "status", "description", "logsource", "detection", "level"}

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}

VALID_CATEGORIES = {
    "process_creation", "network_connection", "file_event",
    "registry_event", "dns_query", "image_load", "driver_load",
    "file_delete", "pipe_created", "wmi_event",
}

VALID_PRODUCTS = {"windows", "linux", "macos"}

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def validate_yaml(text: str) -> ValidationResult:
    """Validate a Sigma rule from YAML text."""
    errors: list[str] = []
    warnings: list[str] = []

    try:
        rule = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return ValidationResult(valid=False, errors=[f"YAML parse error: {exc}"])

    if not isinstance(rule, dict):
        return ValidationResult(valid=False, errors=["Rule must be a YAML mapping"])

    for field in REQUIRED_FIELDS:
        if field not in rule:
            errors.append(f"Missing required field: {field}")

    if errors:
        return ValidationResult(valid=False, errors=errors)

    rule_id = rule.get("id", "")
    if not UUID_RE.match(str(rule_id)):
        errors.append(f"Invalid rule ID (expected UUID): {rule_id}")

    level = rule.get("level", "")
    if level not in VALID_LEVELS:
        errors.append(f"Invalid level: {level}. Must be one of: {', '.join(sorted(VALID_LEVELS))}")

    status = rule.get("status", "")
    if status not in VALID_STATUSES:
        warnings.append(f"Non-standard status: {status}")

    logsource = rule.get("logsource", {})
    if not isinstance(logsource, dict):
        errors.append("logsource must be a mapping")
    else:
        category = logsource.get("category")
        if category and category not in VALID_CATEGORIES:
            warnings.append(f"Non-standard logsource category: {category}")

        product = logsource.get("product")
        if product and product not in VALID_PRODUCTS:
            warnings.append(f"Non-standard logsource product: {product}")

        if not category and not logsource.get("service"):
            errors.append("logsource needs at least a category or service")

    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        errors.append("detection must be a mapping")
    else:
        if "condition" not in detection:
            errors.append("detection must have a condition")
        cond_parts = set(re.findall(r"\b([a-zA-Z_]\w*)\b", str(detection.get("condition", ""))))
        keywords = {"and", "or", "not", "all", "of", "them", "1"}
        named = cond_parts - keywords
        for name in named:
            if name not in detection:
                errors.append(f"Condition references undefined identifier: {name}")

    title = rule.get("title", "")
    if not title or len(str(title)) < 5:
        warnings.append("Title is too short (should be descriptive)")

    if len(str(title)) > 256:
        warnings.append("Title exceeds 256 characters")

    return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)


def validate_file(path: str) -> ValidationResult:
    """Validate a Sigma rule from a file path."""
    from pathlib import Path

    text = Path(path).read_text(encoding="utf-8")
    return validate_yaml(text)
