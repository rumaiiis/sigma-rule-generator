"""Generate Sigma YAML rules from extracted patterns."""

from __future__ import annotations

import uuid
from datetime import date

from sigma_gen.extractor import extract_high_value_fields, extract_patterns
from sigma_gen.models import Detection, EventPattern, RuleSpec
from sigma_gen.templates import (
    format_detection_block,
    get_description,
    get_title_prefix,
    suggest_level,
)


def generate_rule_spec(pattern: EventPattern, title: str | None = None) -> RuleSpec:
    """Generate a RuleSpec from an EventPattern."""
    high_value = extract_high_value_fields(pattern)

    if not high_value:
        high_value = pattern.fields

    selection: dict[str, list[str] | str] = {}
    for field_name, values in high_value.items():
        if len(values) == 1:
            selection[field_name] = values[0]
        else:
            selection[field_name] = values

    total_values = sum(
        len(v) if isinstance(v, list) else 1 for v in selection.values()
    )
    has_cmdline = "CommandLine" in selection

    level = suggest_level(len(selection), total_values, has_cmdline)
    detection = Detection(selection=selection)

    if title is None:
        title = _auto_title(pattern, high_value)

    return RuleSpec(
        title=title,
        description=get_description(pattern.logsource_category),
        logsource_category=pattern.logsource_category,
        logsource_product=pattern.logsource_product,
        logsource_service=pattern.logsource_service,
        detection=detection,
        level=level,
    )


def _auto_title(pattern: EventPattern, fields: dict[str, list[str]]) -> str:
    """Generate a descriptive title from pattern data."""
    prefix = get_title_prefix(pattern.logsource_category)

    if "Image" in fields:
        images = fields["Image"]
        if len(images) == 1:
            binary = images[0].rsplit("\\", 1)[-1]
            return f"{prefix} -- {binary}"

    if "CommandLine" in fields:
        cmd = fields["CommandLine"][0]
        short = cmd[:60] + "..." if len(cmd) > 60 else cmd
        return f"{prefix} -- {short}"

    if "TargetFilename" in fields:
        return f"{prefix} -- File Activity"

    if "TargetObject" in fields:
        return f"{prefix} -- Registry Activity"

    if "DestinationIp" in fields or "DestinationHostname" in fields:
        return f"{prefix} -- Outbound Activity"

    return prefix


def render_rule(spec: RuleSpec) -> str:
    """Render a RuleSpec into a valid Sigma YAML rule string."""
    rule_id = str(uuid.uuid4())
    today = date.today().isoformat()

    detection_block = format_detection_block(
        spec.detection.selection,
        spec.detection.filter_conditions,
    )

    tags_str = "\n".join(f"    - {t}" for t in spec.tags) if spec.tags else "    []"
    refs_str = "\n".join(f"    - {r}" for r in spec.references) if spec.references else "    []"
    fp_str = "\n".join(f"    - {f}" for f in spec.falsepositives)

    lines = [
        f"title: {spec.title}",
        f"id: {rule_id}",
        f"status: {spec.status}",
        f"description: {spec.description}",
        f"references:",
        refs_str,
        f"author: {spec.author}",
        f"date: {today}",
        f"tags:",
        tags_str,
        f"logsource:",
        f"    category: {spec.logsource_category}",
        f"    product: {spec.logsource_product}",
        detection_block,
        f"falsepositives:",
        fp_str,
        f"level: {spec.level}",
    ]

    return "\n".join(lines) + "\n"


def generate_from_events(
    events: list[dict],
    category: str | None = None,
    title: str | None = None,
) -> str:
    """End-to-end: events -> Sigma YAML string."""
    pattern = extract_patterns(events, category=category)
    spec = generate_rule_spec(pattern, title=title)
    return render_rule(spec)
