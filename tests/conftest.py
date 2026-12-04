"""Shared test fixtures for sigma-rule-generator."""

from __future__ import annotations

import pytest


@pytest.fixture
def process_events():
    """Sample process creation events."""
    return [
        {
            "EventID": "1",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Provider_Name": "Microsoft-Windows-Sysmon",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -NoP -W Hidden -Enc AAAA",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "ParentCommandLine": "cmd.exe /c start powershell.exe",
            "User": "LAB\\analyst",
            "IntegrityLevel": "High",
        },
    ]


@pytest.fixture
def network_events():
    """Sample network connection events."""
    return [
        {
            "EventID": "3",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIp": "10.0.50.101",
            "SourcePort": "49821",
            "DestinationIp": "198.51.100.42",
            "DestinationPort": "443",
            "DestinationHostname": "c2-beacon.malware.test",
        },
    ]


@pytest.fixture
def registry_events():
    """Sample registry events."""
    return [
        {
            "EventID": "13",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\reg.exe",
            "EventType": "SetValue",
            "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor",
            "Details": "C:\\Users\\analyst\\AppData\\Local\\Temp\\implant.exe",
            "User": "LAB\\analyst",
        },
    ]


@pytest.fixture
def valid_rule_yaml():
    """A valid Sigma rule YAML string."""
    return """\
title: Test Rule -- Suspicious PowerShell
id: 12345678-1234-1234-1234-123456789012
status: experimental
description: Detects suspicious PowerShell execution
references:
    []
author: Rumais PP
date: 2026-11-30
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: '-Enc'
    condition: selection
falsepositives:
    - Legitimate administrative scripts
level: medium
"""


@pytest.fixture
def invalid_rule_yaml():
    """An invalid Sigma rule YAML string (missing fields)."""
    return """\
title: Incomplete Rule
status: experimental
logsource:
    product: windows
"""
