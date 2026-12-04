"""Tests for field extraction."""

from __future__ import annotations

from sigma_gen.extractor import (
    detect_category,
    detect_product_service,
    extract_high_value_fields,
    extract_patterns,
)


class TestDetectCategory:
    def test_process_creation(self, process_events):
        assert detect_category(process_events) == "process_creation"

    def test_network_connection(self, network_events):
        assert detect_category(network_events) == "network_connection"

    def test_registry_event(self, registry_events):
        assert detect_category(registry_events) == "registry_event"

    def test_fallback_by_fields(self):
        events = [{"CommandLine": "test", "Image": "cmd.exe", "ParentImage": "explorer.exe"}]
        assert detect_category(events) == "process_creation"

    def test_empty_defaults(self):
        assert detect_category([{}]) == "process_creation"


class TestDetectProductService:
    def test_sysmon_channel(self, process_events):
        product, service = detect_product_service(process_events)
        assert product == "windows"
        assert service == "sysmon"

    def test_sysmon_provider(self):
        events = [{"Provider_Name": "Microsoft-Windows-Sysmon"}]
        product, service = detect_product_service(events)
        assert service == "sysmon"

    def test_default(self):
        product, service = detect_product_service([{}])
        assert product == "windows"


class TestExtractPatterns:
    def test_basic_extraction(self, process_events):
        pattern = extract_patterns(process_events)
        assert pattern.logsource_category == "process_creation"
        assert "CommandLine" in pattern.fields
        assert "Image" in pattern.fields
        assert pattern.event_count == 1

    def test_network_extraction(self, network_events):
        pattern = extract_patterns(network_events)
        assert pattern.logsource_category == "network_connection"
        assert "DestinationIp" in pattern.fields

    def test_forced_category(self, process_events):
        pattern = extract_patterns(process_events, category="file_event")
        assert pattern.logsource_category == "file_event"

    def test_empty_events_raises(self):
        import pytest
        with pytest.raises(ValueError):
            extract_patterns([])


class TestExtractHighValueFields:
    def test_filters_noisy_values(self):
        from sigma_gen.models import EventPattern
        pattern = EventPattern(
            logsource_category="process_creation",
            logsource_product="windows",
            logsource_service="sysmon",
            fields={
                "Image": ["C:\\Windows\\System32\\svchost.exe", "C:\\Tools\\implant.exe"],
                "CommandLine": ["suspicious -command"],
            },
        )
        result = extract_high_value_fields(pattern)
        assert "CommandLine" in result

    def test_keeps_low_cardinality(self):
        from sigma_gen.models import EventPattern
        pattern = EventPattern(
            logsource_category="process_creation",
            logsource_product="windows",
            logsource_service="sysmon",
            fields={"Image": ["C:\\Windows\\System32\\cmd.exe"]},
        )
        result = extract_high_value_fields(pattern)
        assert "Image" in result
