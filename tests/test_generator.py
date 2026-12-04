"""Tests for Sigma rule generation."""

from __future__ import annotations

import yaml

from sigma_gen.extractor import extract_patterns
from sigma_gen.generator import generate_from_events, generate_rule_spec, render_rule


class TestGenerateRuleSpec:
    def test_basic_generation(self, process_events):
        pattern = extract_patterns(process_events)
        spec = generate_rule_spec(pattern)
        assert spec.title
        assert spec.logsource_category == "process_creation"
        assert spec.logsource_product == "windows"
        assert spec.detection.selection

    def test_custom_title(self, process_events):
        pattern = extract_patterns(process_events)
        spec = generate_rule_spec(pattern, title="Custom Title")
        assert spec.title == "Custom Title"

    def test_network_rule(self, network_events):
        pattern = extract_patterns(network_events)
        spec = generate_rule_spec(pattern)
        assert spec.logsource_category == "network_connection"


class TestRenderRule:
    def test_produces_valid_yaml(self, process_events):
        pattern = extract_patterns(process_events)
        spec = generate_rule_spec(pattern)
        rule_text = render_rule(spec)
        parsed = yaml.safe_load(rule_text)
        assert parsed["title"] == spec.title
        assert "detection" in parsed
        assert "logsource" in parsed

    def test_has_uuid(self, process_events):
        pattern = extract_patterns(process_events)
        spec = generate_rule_spec(pattern)
        rule_text = render_rule(spec)
        parsed = yaml.safe_load(rule_text)
        assert len(str(parsed["id"])) == 36


class TestGenerateFromEvents:
    def test_end_to_end(self, process_events):
        rule_yaml = generate_from_events(process_events)
        parsed = yaml.safe_load(rule_yaml)
        assert parsed["logsource"]["category"] == "process_creation"
        assert "detection" in parsed

    def test_with_title(self, process_events):
        rule_yaml = generate_from_events(process_events, title="My Rule")
        parsed = yaml.safe_load(rule_yaml)
        assert parsed["title"] == "My Rule"

    def test_with_category_override(self, network_events):
        rule_yaml = generate_from_events(network_events, category="network_connection")
        parsed = yaml.safe_load(rule_yaml)
        assert parsed["logsource"]["category"] == "network_connection"
