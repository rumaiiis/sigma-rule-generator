"""Tests for Sigma rule validation."""

from __future__ import annotations

from sigma_gen.validator import validate_yaml


class TestValidateYaml:
    def test_valid_rule(self, valid_rule_yaml):
        result = validate_yaml(valid_rule_yaml)
        assert result.valid is True
        assert len(result.errors) == 0

    def test_missing_fields(self):
        result = validate_yaml("title: Incomplete\nstatus: test\n")
        assert result.valid is False
        assert any("Missing required" in e for e in result.errors)

    def test_invalid_yaml(self):
        result = validate_yaml(": : : broken yaml [[[")
        assert result.valid is False

    def test_non_mapping(self):
        result = validate_yaml("- just a list\n- of items\n")
        assert result.valid is False
        assert any("mapping" in e for e in result.errors)

    def test_invalid_level(self):
        rule = """\
title: Bad Level Rule
id: 12345678-1234-1234-1234-123456789012
status: experimental
description: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: test
    condition: selection
level: extreme
"""
        result = validate_yaml(rule)
        assert result.valid is False
        assert any("Invalid level" in e for e in result.errors)

    def test_invalid_uuid(self):
        rule = """\
title: Bad ID Rule
id: not-a-uuid
status: experimental
description: test
logsource:
    category: process_creation
detection:
    selection:
        Image: test
    condition: selection
level: medium
"""
        result = validate_yaml(rule)
        assert result.valid is False
        assert any("Invalid rule ID" in e for e in result.errors)

    def test_missing_condition(self):
        rule = """\
title: No Condition
id: 12345678-1234-1234-1234-123456789012
status: experimental
description: test
logsource:
    category: process_creation
detection:
    selection:
        Image: test
level: medium
"""
        result = validate_yaml(rule)
        assert result.valid is False
        assert any("condition" in e for e in result.errors)

    def test_undefined_condition_reference(self):
        rule = """\
title: Undefined Ref
id: 12345678-1234-1234-1234-123456789012
status: experimental
description: test
logsource:
    category: process_creation
detection:
    selection:
        Image: test
    condition: selection and not filter_fp
level: medium
"""
        result = validate_yaml(rule)
        assert result.valid is False
        assert any("undefined" in e.lower() for e in result.errors)

    def test_warnings_for_nonstandard(self):
        rule = """\
title: Nonstandard Category
id: 12345678-1234-1234-1234-123456789012
status: experimental
description: test
logsource:
    category: custom_thing
    product: custom_os
detection:
    selection:
        field: value
    condition: selection
level: medium
"""
        result = validate_yaml(rule)
        assert result.valid is True
        assert len(result.warnings) >= 1

    def test_invalid_rule_missing_logsource_category(self, invalid_rule_yaml):
        result = validate_yaml(invalid_rule_yaml)
        assert result.valid is False
