"""Enrich Sigma rules with MITRE ATT&CK technique suggestions."""

from __future__ import annotations

import re

import yaml

from sigma_gen.models import AttackMapping

TECHNIQUE_PATTERNS: list[dict] = [
    {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "execution",
        "patterns": [
            re.compile(r"powershell", re.IGNORECASE),
            re.compile(r"pwsh", re.IGNORECASE),
            re.compile(r"\bIEX\b"),
            re.compile(r"Invoke-Expression", re.IGNORECASE),
            re.compile(r"EncodedCommand", re.IGNORECASE),
            re.compile(r"-enc\b", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1059.003",
        "technique_name": "Windows Command Shell",
        "tactic": "execution",
        "patterns": [
            re.compile(r"cmd\.exe", re.IGNORECASE),
            re.compile(r"cmd\s*/c\b", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1053.005",
        "technique_name": "Scheduled Task",
        "tactic": "persistence",
        "patterns": [
            re.compile(r"schtasks", re.IGNORECASE),
            re.compile(r"at\.exe", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1547.001",
        "technique_name": "Registry Run Keys",
        "tactic": "persistence",
        "patterns": [
            re.compile(r"CurrentVersion\\Run", re.IGNORECASE),
            re.compile(r"\\RunOnce\\", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1003.001",
        "technique_name": "LSASS Memory",
        "tactic": "credential-access",
        "patterns": [
            re.compile(r"lsass", re.IGNORECASE),
            re.compile(r"mimikatz", re.IGNORECASE),
            re.compile(r"sekurlsa", re.IGNORECASE),
            re.compile(r"procdump.*lsass", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1070.004",
        "technique_name": "File Deletion",
        "tactic": "defense-evasion",
        "patterns": [
            re.compile(r"del\s+/[fq]", re.IGNORECASE),
            re.compile(r"Remove-Item", re.IGNORECASE),
            re.compile(r"erase\s+", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1021.002",
        "technique_name": "SMB/Windows Admin Shares",
        "tactic": "lateral-movement",
        "patterns": [
            re.compile(r"\\\\[^\\]+\\(C|ADMIN)\$", re.IGNORECASE),
            re.compile(r"net\s+use\s+\\\\", re.IGNORECASE),
            re.compile(r"PsExec", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1071.001",
        "technique_name": "Web Protocols",
        "tactic": "command-and-control",
        "patterns": [
            re.compile(r"Invoke-WebRequest", re.IGNORECASE),
            re.compile(r"curl\.exe", re.IGNORECASE),
            re.compile(r"wget", re.IGNORECASE),
            re.compile(r"Net\.WebClient", re.IGNORECASE),
            re.compile(r"DownloadString", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1218.011",
        "technique_name": "Rundll32",
        "tactic": "defense-evasion",
        "patterns": [
            re.compile(r"rundll32", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1218.010",
        "technique_name": "Regsvr32",
        "tactic": "defense-evasion",
        "patterns": [
            re.compile(r"regsvr32", re.IGNORECASE),
            re.compile(r"scrobj\.dll", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1055",
        "technique_name": "Process Injection",
        "tactic": "defense-evasion",
        "patterns": [
            re.compile(r"VirtualAllocEx", re.IGNORECASE),
            re.compile(r"WriteProcessMemory", re.IGNORECASE),
            re.compile(r"CreateRemoteThread", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "tactic": "discovery",
        "patterns": [
            re.compile(r"systeminfo", re.IGNORECASE),
            re.compile(r"hostname", re.IGNORECASE),
            re.compile(r"whoami", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "discovery",
        "patterns": [
            re.compile(r"nmap", re.IGNORECASE),
            re.compile(r"masscan", re.IGNORECASE),
            re.compile(r"Test-NetConnection", re.IGNORECASE),
        ],
    },
    {
        "technique_id": "T1027",
        "technique_name": "Obfuscated Files or Information",
        "tactic": "defense-evasion",
        "patterns": [
            re.compile(r"FromBase64String", re.IGNORECASE),
            re.compile(r"-encodedcommand", re.IGNORECASE),
            re.compile(r"certutil.*-decode", re.IGNORECASE),
        ],
    },
]


def suggest_techniques(rule_text: str) -> list[AttackMapping]:
    """Suggest MITRE ATT&CK techniques based on rule content."""
    suggestions: list[AttackMapping] = []

    for entry in TECHNIQUE_PATTERNS:
        match_count = 0
        total_patterns = len(entry["patterns"])

        for pattern in entry["patterns"]:
            if pattern.search(rule_text):
                match_count += 1

        if match_count > 0:
            confidence = match_count / total_patterns
            suggestions.append(AttackMapping(
                technique_id=entry["technique_id"],
                technique_name=entry["technique_name"],
                tactic=entry["tactic"],
                confidence=round(confidence, 2),
            ))

    suggestions.sort(key=lambda m: m.confidence, reverse=True)
    return suggestions


def enrich_rule(rule_yaml: str) -> str:
    """Add ATT&CK tags to an existing Sigma rule YAML string."""
    suggestions = suggest_techniques(rule_yaml)
    if not suggestions:
        return rule_yaml

    try:
        rule = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return rule_yaml

    if not isinstance(rule, dict):
        return rule_yaml

    existing_tags = rule.get("tags", [])
    if not isinstance(existing_tags, list):
        existing_tags = []

    existing_ids = set()
    for tag in existing_tags:
        parts = str(tag).split(".")
        if len(parts) >= 2:
            existing_ids.add(".".join(parts[:2]))

    for mapping in suggestions:
        if mapping.confidence < 0.3:
            continue
        tag = f"attack.{mapping.tactic}"
        tech_tag = f"attack.{mapping.technique_id.lower()}"
        if tag not in existing_tags:
            existing_tags.append(tag)
        if tech_tag not in existing_tags:
            existing_tags.append(tech_tag)

    rule["tags"] = existing_tags
    return yaml.dump(rule, default_flow_style=False, sort_keys=False)
