"""Extract detection-relevant fields from parsed events."""

from __future__ import annotations

import logging
import re
from collections import defaultdict

from sigma_gen.models import EventPattern

logger = logging.getLogger(__name__)

CATEGORY_FIELDS: dict[str, list[str]] = {
    "process_creation": [
        "CommandLine", "Image", "ParentImage", "ParentCommandLine",
        "User", "IntegrityLevel", "OriginalFileName", "Hashes",
        "CurrentDirectory", "Company", "Product",
    ],
    "network_connection": [
        "DestinationIp", "DestinationPort", "DestinationHostname",
        "SourceIp", "SourcePort", "Image", "User", "Protocol",
        "Initiated",
    ],
    "file_event": [
        "TargetFilename", "Image", "CreationUtcTime", "User",
    ],
    "registry_event": [
        "TargetObject", "Details", "Image", "EventType", "User",
    ],
    "dns_query": [
        "QueryName", "QueryResults", "Image", "QueryType",
    ],
    "image_load": [
        "ImageLoaded", "Image", "Signed", "Signature", "Hashes",
    ],
}

CATEGORY_DETECT_KEYS: dict[str, dict[str, str]] = {
    "process_creation": {
        "EventID": "1",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
    },
    "network_connection": {
        "EventID": "3",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
    },
    "file_event": {
        "EventID": "11",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
    },
    "registry_event": {
        "EventID": "13",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
    },
    "dns_query": {
        "EventID": "22",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
    },
}

_EID_TO_CATEGORY = {
    "1": "process_creation",
    "3": "network_connection",
    "11": "file_event",
    "13": "registry_event",
    "22": "dns_query",
    "7": "image_load",
}

_CHANNEL_PRODUCT = {
    "microsoft-windows-sysmon/operational": ("windows", "sysmon"),
    "security": ("windows", "security"),
    "system": ("windows", "system"),
    "microsoft-windows-powershell/operational": ("windows", "powershell"),
}


def detect_category(events: list[dict]) -> str:
    """Detect the log source category from event data."""
    for event in events:
        eid = str(event.get("EventID", event.get("event_id", "")))
        if eid in _EID_TO_CATEGORY:
            return _EID_TO_CATEGORY[eid]

    field_scores: dict[str, int] = defaultdict(int)
    all_keys = set()
    for event in events:
        all_keys.update(event.keys())

    for category, fields in CATEGORY_FIELDS.items():
        for f in fields:
            if f in all_keys:
                field_scores[category] += 1

    if field_scores:
        return max(field_scores, key=field_scores.get)

    return "process_creation"


def detect_product_service(events: list[dict]) -> tuple[str, str]:
    """Detect product and service from event channel or provider."""
    for event in events:
        channel = str(event.get("Channel", event.get("channel", ""))).lower()
        if channel in _CHANNEL_PRODUCT:
            return _CHANNEL_PRODUCT[channel]

        provider = str(event.get("Provider_Name", event.get("ProviderName", ""))).lower()
        if "sysmon" in provider:
            return ("windows", "sysmon")
        if "powershell" in provider:
            return ("windows", "powershell")

    return ("windows", "sysmon")


def extract_patterns(events: list[dict], category: str | None = None) -> EventPattern:
    """Extract detection-relevant fields from events into a pattern."""
    if not events:
        raise ValueError("No events to extract patterns from")

    if category is None:
        category = detect_category(events)

    product, service = detect_product_service(events)
    target_fields = CATEGORY_FIELDS.get(category, list(CATEGORY_FIELDS["process_creation"]))

    field_values: dict[str, list[str]] = defaultdict(list)

    for event in events:
        for field_name in target_fields:
            value = event.get(field_name)
            if value and str(value).strip():
                clean = str(value).strip()
                if clean not in field_values[field_name]:
                    field_values[field_name].append(clean)

    return EventPattern(
        logsource_category=category,
        logsource_product=product,
        logsource_service=service,
        fields=dict(field_values),
        event_count=len(events),
    )


def extract_high_value_fields(pattern: EventPattern) -> dict[str, list[str]]:
    """Filter to only high-signal detection fields (drop noisy ones)."""
    noisy_patterns = [
        re.compile(r"^C:\\Windows\\System32\\", re.IGNORECASE),
        re.compile(r"^NT AUTHORITY\\", re.IGNORECASE),
    ]

    result: dict[str, list[str]] = {}
    for field_name, values in pattern.fields.items():
        filtered = []
        for v in values:
            is_noisy = any(p.match(v) for p in noisy_patterns)
            if not is_noisy or len(values) <= 2:
                filtered.append(v)
        if filtered:
            result[field_name] = filtered

    return result
