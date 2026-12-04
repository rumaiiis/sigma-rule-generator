"""Data models for sigma rule generation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class EventPattern:
    """Represents a pattern extracted from one or more events."""

    logsource_category: str
    logsource_product: str
    logsource_service: str
    fields: dict[str, list[str]]
    event_count: int = 1
    sample_file: str = ""


@dataclass
class Detection:
    """A single detection block within a Sigma rule."""

    selection: dict[str, list[str] | str]
    filter_conditions: Optional[dict[str, list[str] | str]] = None
    condition: str = "selection"


@dataclass
class RuleSpec:
    """Full specification for a Sigma rule to generate."""

    title: str
    description: str
    logsource_category: str
    logsource_product: str
    logsource_service: str
    detection: Detection
    level: str = "medium"
    status: str = "experimental"
    author: str = "Rumais PP"
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=lambda: ["Legitimate administrative activity"])
    references: list[str] = field(default_factory=list)


@dataclass
class ValidationResult:
    """Result of validating a Sigma rule."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class AttackMapping:
    """MITRE ATT&CK technique suggestion."""

    technique_id: str
    technique_name: str
    tactic: str
    confidence: float = 0.0
