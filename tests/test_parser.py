"""Tests for event parser."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from sigma_gen.parser import detect_format, parse_csv, parse_file, parse_json, parse_xml


class TestParseJson:
    def test_array_of_events(self):
        data = [{"EventID": "1", "Image": "cmd.exe"}, {"EventID": "1", "Image": "powershell.exe"}]
        result = parse_json(json.dumps(data))
        assert len(result) == 2

    def test_single_event(self):
        result = parse_json('{"EventID": "1", "Image": "cmd.exe"}')
        assert len(result) == 1
        assert result[0]["EventID"] == "1"

    def test_wrapped_in_events_key(self):
        data = {"Events": [{"EventID": "1"}, {"EventID": "3"}]}
        result = parse_json(json.dumps(data))
        assert len(result) == 2

    def test_wrapped_in_records_key(self):
        data = {"records": [{"EventID": "1"}]}
        result = parse_json(json.dumps(data))
        assert len(result) == 1

    def test_empty_array(self):
        assert parse_json("[]") == []


class TestParseXml:
    def test_simple_event(self):
        xml = """<Event>
            <System><EventID>1</EventID><Channel>Sysmon</Channel></System>
            <EventData>
                <Data Name="Image">powershell.exe</Data>
                <Data Name="CommandLine">powershell -enc AAA</Data>
            </EventData>
        </Event>"""
        result = parse_xml(xml)
        assert len(result) >= 1
        event = result[0]
        assert event.get("Image") == "powershell.exe"

    def test_invalid_xml(self):
        result = parse_xml("<<<not xml at all>>>")
        assert result == []


class TestParseCsv:
    def test_basic_csv(self):
        csv_text = "EventID,Image,CommandLine\n1,cmd.exe,cmd /c whoami\n1,powershell.exe,powershell -enc AAA"
        result = parse_csv(csv_text)
        assert len(result) == 2
        assert result[0]["EventID"] == "1"
        assert result[1]["Image"] == "powershell.exe"


class TestParseFile:
    def test_json_file(self, process_events):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(process_events, f)
            f.flush()
            result = parse_file(f.name)
        assert len(result) == 1

    def test_csv_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write("EventID,Image\n1,cmd.exe\n")
            f.flush()
            result = parse_file(f.name)
        assert len(result) == 1

    def test_unsupported_format(self):
        with pytest.raises(ValueError, match="Unsupported"):
            parse_file("events.xyz")


class TestDetectFormat:
    def test_json(self):
        assert detect_format("events.json") == "json"

    def test_xml(self):
        assert detect_format("events.xml") == "xml"

    def test_csv(self):
        assert detect_format("events.csv") == "csv"

    def test_unknown(self):
        assert detect_format("events.bin") == "unknown"
