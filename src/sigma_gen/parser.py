"""Parse Windows event log samples from JSON, XML, or CSV."""

from __future__ import annotations

import csv
import io
import json
import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


def parse_file(path: str) -> list[dict]:
    """Parse an event file and return a list of event dicts."""
    p = Path(path)
    suffix = p.suffix.lower()

    if suffix == ".json":
        return parse_json(p.read_text(encoding="utf-8"))
    elif suffix == ".xml":
        return parse_xml(p.read_text(encoding="utf-8"))
    elif suffix == ".csv":
        return parse_csv(p.read_text(encoding="utf-8"))
    else:
        raise ValueError(f"Unsupported file format: {suffix}")


def parse_json(text: str) -> list[dict]:
    """Parse JSON event data. Accepts an array or single object."""
    data = json.loads(text)
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict):
        if "Events" in data:
            return data["Events"]
        if "records" in data:
            return data["records"]
        return [data]
    return []


def parse_xml(text: str) -> list[dict]:
    """Parse EVTX-style XML events into dicts."""
    events: list[dict] = []
    try:
        root = ET.fromstring(f"<root>{text}</root>")
    except ET.ParseError:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            logger.warning("Failed to parse XML")
            return []

    for event_el in root.iter():
        if event_el.tag.endswith("Event") or event_el.tag == "Event":
            event = _xml_event_to_dict(event_el)
            if event:
                events.append(event)

    if not events:
        event = _xml_event_to_dict(root)
        if event:
            events.append(event)

    return events


def _xml_event_to_dict(el: ET.Element) -> Optional[dict]:
    """Convert a single XML Event element to a flat dict."""
    result: dict[str, str] = {}

    for child in el.iter():
        tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag

        if tag == "Data" and child.attrib.get("Name"):
            name = child.attrib["Name"]
            if child.text and child.text.strip():
                result[name] = child.text.strip()
        elif child.text and child.text.strip() and tag not in ("Event", "System", "EventData"):
            result[tag] = child.text.strip()

        for attr_name, attr_val in child.attrib.items():
            if attr_name != "Name":
                result[f"{tag}_{attr_name}"] = attr_val

    return result if result else None


def parse_csv(text: str) -> list[dict]:
    """Parse CSV event data."""
    reader = csv.DictReader(io.StringIO(text))
    return [dict(row) for row in reader]


def detect_format(path: str) -> str:
    """Detect the format of an event file by extension."""
    suffix = Path(path).suffix.lower()
    format_map = {".json": "json", ".xml": "xml", ".csv": "csv"}
    return format_map.get(suffix, "unknown")
