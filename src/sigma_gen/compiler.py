"""Cross-platform Sigma rule compiler -- converts rules to Splunk SPL, KQL, and Lucene."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

import yaml


@dataclass
class CompiledRule:
    title: str
    rule_id: str
    platform: str
    query: str
    source_yaml: str
    warnings: list[str] = field(default_factory=list)


FIELD_MAP_KQL = {
    "CommandLine": "CommandLine",
    "ParentCommandLine": "ParentCommandLine",
    "Image": "NewProcessName",
    "ParentImage": "ParentProcessName",
    "User": "SubjectUserName",
    "SourceIP": "IpAddress",
    "DestinationIP": "DestinationIp",
    "DestinationPort": "DestinationPort",
    "EventID": "EventID",
    "LogonType": "LogonType",
}

FIELD_MAP_SPL = {
    "CommandLine": "CommandLine",
    "ParentCommandLine": "ParentCommandLine",
    "Image": "process",
    "ParentImage": "parent_process",
    "User": "user",
    "SourceIP": "src_ip",
    "DestinationIP": "dest_ip",
    "DestinationPort": "dest_port",
    "EventID": "EventCode",
    "LogonType": "Logon_Type",
}

FIELD_MAP_LUCENE = {
    "CommandLine": "process.command_line",
    "ParentCommandLine": "process.parent.command_line",
    "Image": "process.executable",
    "ParentImage": "process.parent.executable",
    "User": "user.name",
    "SourceIP": "source.ip",
    "DestinationIP": "destination.ip",
    "DestinationPort": "destination.port",
    "EventID": "event.code",
    "LogonType": "winlog.event_data.LogonType",
}


def _map_field(field_name: str, field_map: dict[str, str]) -> str:
    base = field_name.split("|")[0]
    return field_map.get(base, base)


def _escape_value(value: str, platform: str) -> str:
    if platform == "spl":
        return value.replace("\\", "\\\\").replace('"', '\\"')
    elif platform == "kql":
        return value.replace("\\", "\\\\").replace('"', '\\"')
    else:
        special = r'+-=&|><!(){}[]^"~*?:\/'
        escaped = ""
        for c in value:
            if c in special:
                escaped += f"\\{c}"
            else:
                escaped += c
        return escaped


def _compile_value(value: str, field_name: str, platform: str) -> str:
    modifiers = field_name.split("|")[1:] if "|" in field_name else []

    if "endswith" in modifiers:
        if platform == "spl":
            return f'"*{_escape_value(value, platform)}"'
        elif platform == "kql":
            return f'endswith "{_escape_value(value, platform)}"'
        else:
            return f"*{_escape_value(value, platform)}"
    elif "startswith" in modifiers:
        if platform == "spl":
            return f'"{_escape_value(value, platform)}*"'
        elif platform == "kql":
            return f'startswith "{_escape_value(value, platform)}"'
        else:
            return f"{_escape_value(value, platform)}*"
    elif "contains" in modifiers:
        if platform == "spl":
            return f'"*{_escape_value(value, platform)}*"'
        elif platform == "kql":
            return f'contains "{_escape_value(value, platform)}"'
        else:
            return f"*{_escape_value(value, platform)}*"
    elif "re" in modifiers:
        if platform == "spl":
            return value
        elif platform == "kql":
            return value
        else:
            return f"/{value}/"
    else:
        if "*" in value:
            if platform == "spl":
                return f'"{_escape_value(value, platform)}"'
            elif platform == "kql":
                wild = _escape_value(value, platform)
                return f'matches regex @"{wild.replace("*", ".*")}"'
            else:
                return _escape_value(value, platform)
        return f'"{_escape_value(value, platform)}"'


def _compile_selection_spl(
    name: str,
    sel: dict,
    field_map: dict[str, str],
) -> str:
    clauses = []
    for raw_field, values in sel.items():
        mapped = _map_field(raw_field, field_map)
        if not isinstance(values, list):
            values = [values]

        if "re" in raw_field.split("|")[1:]:
            parts = [f'{mapped}="{v}"' for v in values]
        else:
            parts = [f'{mapped}={_compile_value(str(v), raw_field, "spl")}' for v in values]

        if len(parts) == 1:
            clauses.append(parts[0])
        else:
            clauses.append(f"({' OR '.join(parts)})")

    return f"({' AND '.join(clauses)})"


def _compile_selection_kql(
    name: str,
    sel: dict,
    field_map: dict[str, str],
) -> str:
    clauses = []
    for raw_field, values in sel.items():
        mapped = _map_field(raw_field, field_map)
        if not isinstance(values, list):
            values = [values]

        modifiers = raw_field.split("|")[1:] if "|" in raw_field else []
        parts = []
        for v in values:
            sv = str(v)
            if "contains" in modifiers:
                parts.append(f'{mapped} contains "{sv}"')
            elif "endswith" in modifiers:
                parts.append(f'{mapped} endswith "{sv}"')
            elif "startswith" in modifiers:
                parts.append(f'{mapped} startswith "{sv}"')
            elif "re" in modifiers:
                parts.append(f'{mapped} matches regex @"{sv}"')
            elif "*" in sv:
                regex_val = sv.replace("*", ".*")
                parts.append(f'{mapped} matches regex @"^{regex_val}$"')
            else:
                parts.append(f'{mapped} == "{sv}"')

        if len(parts) == 1:
            clauses.append(parts[0])
        else:
            clauses.append(f"({' or '.join(parts)})")

    return f"({' and '.join(clauses)})"


def _compile_selection_lucene(
    name: str,
    sel: dict,
    field_map: dict[str, str],
) -> str:
    clauses = []
    for raw_field, values in sel.items():
        mapped = _map_field(raw_field, field_map)
        if not isinstance(values, list):
            values = [values]

        parts = [f"{mapped}:{_compile_value(str(v), raw_field, 'lucene')}" for v in values]

        if len(parts) == 1:
            clauses.append(parts[0])
        else:
            clauses.append(f"({' OR '.join(parts)})")

    return f"({' AND '.join(clauses)})"


def compile_rule(rule_yaml: str, platform: str) -> CompiledRule:
    parsed = yaml.safe_load(rule_yaml)
    if not isinstance(parsed, dict):
        return CompiledRule(
            title="<invalid>", rule_id="", platform=platform,
            query="", source_yaml=rule_yaml,
            warnings=["Not a valid YAML mapping"],
        )

    title = parsed.get("title", "<untitled>")
    rule_id = parsed.get("id", "")
    detection = parsed.get("detection", {})
    condition = detection.get("condition", "selection")

    if platform == "spl":
        field_map = FIELD_MAP_SPL
        compile_fn = _compile_selection_spl
    elif platform == "kql":
        field_map = FIELD_MAP_KQL
        compile_fn = _compile_selection_kql
    else:
        field_map = FIELD_MAP_LUCENE
        compile_fn = _compile_selection_lucene

    selections: dict[str, str] = {}
    warnings = []
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            selections[key] = compile_fn(key, value, field_map)
        else:
            warnings.append(f"Skipped non-dict detection block: {key}")

    query = condition
    for name, compiled in sorted(selections.items(), key=lambda x: -len(x[0])):
        query = query.replace(name, compiled)

    query = query.replace(" and ", " AND ").replace(" or ", " OR ").replace("not ", "NOT ")

    return CompiledRule(
        title=title,
        rule_id=rule_id,
        platform=platform,
        query=query,
        source_yaml=rule_yaml,
        warnings=warnings,
    )


def compile_to_all(rule_yaml: str) -> dict[str, CompiledRule]:
    return {
        platform: compile_rule(rule_yaml, platform)
        for platform in ("spl", "kql", "lucene")
    }


def print_compiled(results: dict[str, CompiledRule]) -> None:
    for platform, result in results.items():
        print(f"\n{'=' * 60}")
        print(f"  {platform.upper()} -- {result.title}")
        print(f"{'=' * 60}")
        print(result.query)
        if result.warnings:
            for w in result.warnings:
                print(f"  [!] {w}")
