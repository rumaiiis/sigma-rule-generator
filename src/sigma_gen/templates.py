"""Sigma rule templates by log source category."""

from __future__ import annotations

from typing import Optional

RULE_TEMPLATE = """\
title: {title}
id: {rule_id}
status: {status}
description: {description}
references: {references}
author: {author}
date: {date}
tags: {tags}
logsource:
    category: {category}
    product: {product}
{detection}
falsepositives: {falsepositives}
level: {level}
"""

CATEGORY_TITLES: dict[str, str] = {
    "process_creation": "Suspicious Process Creation",
    "network_connection": "Suspicious Network Connection",
    "file_event": "Suspicious File Creation",
    "registry_event": "Suspicious Registry Modification",
    "dns_query": "Suspicious DNS Query",
    "image_load": "Suspicious Image Load",
}

CATEGORY_DESCRIPTIONS: dict[str, str] = {
    "process_creation": "Detects suspicious process creation based on command line patterns and parent-child relationships",
    "network_connection": "Detects suspicious outbound network connections to unusual destinations",
    "file_event": "Detects suspicious file creation or modification events",
    "registry_event": "Detects suspicious registry key modifications",
    "dns_query": "Detects suspicious DNS resolution attempts",
    "image_load": "Detects loading of suspicious DLLs or modules",
}

LEVEL_THRESHOLDS: dict[str, int] = {
    "informational": 1,
    "low": 2,
    "medium": 3,
    "high": 5,
    "critical": 8,
}


def get_title_prefix(category: str) -> str:
    """Get a default title prefix for a category."""
    return CATEGORY_TITLES.get(category, "Suspicious Activity")


def get_description(category: str) -> str:
    """Get a default description for a category."""
    return CATEGORY_DESCRIPTIONS.get(category, "Detects suspicious activity based on event patterns")


def suggest_level(field_count: int, value_count: int, has_commandline: bool = False) -> str:
    """Suggest a severity level based on detection specificity."""
    score = 0
    if field_count >= 3:
        score += 2
    elif field_count >= 2:
        score += 1

    if value_count <= 3:
        score += 2
    elif value_count <= 5:
        score += 1

    if has_commandline:
        score += 1

    for level, threshold in sorted(LEVEL_THRESHOLDS.items(), key=lambda x: x[1], reverse=True):
        if score >= threshold:
            return level
    return "informational"


def format_detection_block(
    selection: dict[str, list[str] | str],
    filter_cond: Optional[dict[str, list[str] | str]] = None,
) -> str:
    """Format a detection block as YAML text."""
    lines = ["detection:"]
    lines.append("    selection:")
    for key, val in selection.items():
        if isinstance(val, list):
            if len(val) == 1:
                lines.append(f"        {key}: '{val[0]}'")
            else:
                lines.append(f"        {key}:")
                for v in val:
                    lines.append(f"            - '{v}'")
        else:
            lines.append(f"        {key}: '{val}'")

    if filter_cond:
        lines.append("    filter:")
        for key, val in filter_cond.items():
            if isinstance(val, list):
                lines.append(f"        {key}:")
                for v in val:
                    lines.append(f"            - '{v}'")
            else:
                lines.append(f"        {key}: '{val}'")
        lines.append("    condition: selection and not filter")
    else:
        lines.append("    condition: selection")

    return "\n".join(lines)
