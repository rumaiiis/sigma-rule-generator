"""Tests for ATT&CK enrichment."""

from __future__ import annotations

import yaml

from sigma_gen.enricher import enrich_rule, suggest_techniques


class TestSuggestTechniques:
    def test_powershell_detection(self):
        text = "powershell.exe -NoP -W Hidden -Enc AAAA IEX (New-Object Net.WebClient).DownloadString"
        suggestions = suggest_techniques(text)
        technique_ids = [s.technique_id for s in suggestions]
        assert "T1059.001" in technique_ids

    def test_lsass_detection(self):
        text = "procdump.exe -accepteula -ma lsass.exe"
        suggestions = suggest_techniques(text)
        technique_ids = [s.technique_id for s in suggestions]
        assert "T1003.001" in technique_ids

    def test_scheduled_task(self):
        text = "schtasks /create /sc DAILY /tn backdoor"
        suggestions = suggest_techniques(text)
        technique_ids = [s.technique_id for s in suggestions]
        assert "T1053.005" in technique_ids

    def test_registry_persistence(self):
        text = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor"
        suggestions = suggest_techniques(text)
        technique_ids = [s.technique_id for s in suggestions]
        assert "T1547.001" in technique_ids

    def test_no_matches(self):
        text = "normal harmless text with no attack indicators"
        suggestions = suggest_techniques(text)
        assert len(suggestions) == 0

    def test_confidence_ordering(self):
        text = "powershell.exe IEX Invoke-Expression -EncodedCommand FromBase64String"
        suggestions = suggest_techniques(text)
        for i in range(len(suggestions) - 1):
            assert suggestions[i].confidence >= suggestions[i + 1].confidence

    def test_lateral_movement(self):
        text = "PsExec.exe \\\\SERVER01\\ADMIN$ -s cmd.exe"
        suggestions = suggest_techniques(text)
        technique_ids = [s.technique_id for s in suggestions]
        assert "T1021.002" in technique_ids

    def test_discovery_commands(self):
        text = "whoami /all && systeminfo && hostname"
        suggestions = suggest_techniques(text)
        technique_ids = [s.technique_id for s in suggestions]
        assert "T1082" in technique_ids


class TestEnrichRule:
    def test_adds_tags(self, valid_rule_yaml):
        enriched = enrich_rule(valid_rule_yaml)
        parsed = yaml.safe_load(enriched)
        tags = parsed.get("tags", [])
        assert any("attack.execution" in str(t) for t in tags)

    def test_no_match_returns_original(self):
        rule = "title: No matches\ndetection:\n  selection:\n    field: value\n"
        result = enrich_rule(rule)
        assert result == rule

    def test_invalid_yaml_returns_original(self):
        bad = ": : broken"
        assert enrich_rule(bad) == bad
