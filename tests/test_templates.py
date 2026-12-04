"""Tests for rule templates."""

from __future__ import annotations

from sigma_gen.templates import (
    format_detection_block,
    get_description,
    get_title_prefix,
    suggest_level,
)


class TestGetTitlePrefix:
    def test_process_creation(self):
        assert "Process" in get_title_prefix("process_creation")

    def test_network_connection(self):
        assert "Network" in get_title_prefix("network_connection")

    def test_unknown(self):
        assert "Suspicious" in get_title_prefix("unknown_category")


class TestGetDescription:
    def test_known_category(self):
        desc = get_description("process_creation")
        assert "process" in desc.lower()

    def test_unknown_category(self):
        desc = get_description("unknown")
        assert "suspicious" in desc.lower()


class TestSuggestLevel:
    def test_high_specificity(self):
        level = suggest_level(field_count=4, value_count=2, has_commandline=True)
        assert level in ("high", "critical")

    def test_low_specificity(self):
        level = suggest_level(field_count=1, value_count=10, has_commandline=False)
        assert level in ("informational", "low")

    def test_medium(self):
        level = suggest_level(field_count=2, value_count=4, has_commandline=False)
        assert level in ("low", "medium")


class TestFormatDetectionBlock:
    def test_simple_selection(self):
        block = format_detection_block({"Image": "cmd.exe"})
        assert "selection:" in block
        assert "condition: selection" in block
        assert "cmd.exe" in block

    def test_list_values(self):
        block = format_detection_block({"Image": ["cmd.exe", "powershell.exe"]})
        assert "cmd.exe" in block
        assert "powershell.exe" in block

    def test_with_filter(self):
        block = format_detection_block(
            {"Image": "cmd.exe"},
            filter_cond={"User": "NT AUTHORITY\\SYSTEM"},
        )
        assert "filter:" in block
        assert "selection and not filter" in block

    def test_single_value_list(self):
        block = format_detection_block({"Image": ["cmd.exe"]})
        assert "cmd.exe" in block
