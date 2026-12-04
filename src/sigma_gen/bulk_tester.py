"""Bulk testing mode -- validate Sigma rules against sample log data."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TestCase:
    rule_title: str = ""
    log_sample: dict[str, Any] = field(default_factory=dict)
    expected_match: bool = True
    description: str = ""


@dataclass
class TestResult:
    rule_title: str = ""
    test_description: str = ""
    expected: bool = True
    actual: bool = False
    passed: bool = False
    details: str = ""


@dataclass
class BulkTestReport:
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    results: list[TestResult] = field(default_factory=list)
    pass_rate: float = 0.0


def _match_selection(selection: dict[str, Any], log_entry: dict[str, Any]) -> bool:
    """Check if a log entry matches a Sigma selection block."""
    for field_name, expected_values in selection.items():
        actual = log_entry.get(field_name, "")
        if actual is None:
            actual = ""

        if isinstance(expected_values, str):
            expected_values = [expected_values]

        if isinstance(expected_values, list):
            matched = False
            for ev in expected_values:
                ev_str = str(ev).lower()
                actual_str = str(actual).lower()

                if ev_str.startswith("*") and ev_str.endswith("*"):
                    if ev_str[1:-1] in actual_str:
                        matched = True
                        break
                elif ev_str.startswith("*"):
                    if actual_str.endswith(ev_str[1:]):
                        matched = True
                        break
                elif ev_str.endswith("*"):
                    if actual_str.startswith(ev_str[:-1]):
                        matched = True
                        break
                elif actual_str == ev_str:
                    matched = True
                    break

            if not matched:
                return False

    return True


def run_test(
    selection: dict[str, Any],
    condition: str,
    test_case: TestCase,
    filter_conditions: dict[str, Any] | None = None,
) -> TestResult:
    """Run a single test case against a rule's detection logic."""
    try:
        matched = _match_selection(selection, test_case.log_sample)

        if filter_conditions and matched:
            filter_match = _match_selection(filter_conditions, test_case.log_sample)
            if "not" in condition.lower():
                matched = matched and not filter_match
            else:
                matched = matched and filter_match

        passed = (matched == test_case.expected_match)

        return TestResult(
            rule_title=test_case.rule_title,
            test_description=test_case.description,
            expected=test_case.expected_match,
            actual=matched,
            passed=passed,
            details=f"Selection match: {matched}",
        )
    except Exception as e:
        return TestResult(
            rule_title=test_case.rule_title,
            test_description=test_case.description,
            expected=test_case.expected_match,
            actual=False,
            passed=False,
            details=f"Error: {e}",
        )


def bulk_test(
    rules: list[dict[str, Any]],
    test_cases: list[TestCase],
) -> BulkTestReport:
    """Run all test cases against their target rules."""
    results: list[TestResult] = []
    errors = 0

    rule_map: dict[str, dict[str, Any]] = {}
    for rule in rules:
        title = rule.get("title", "")
        rule_map[title] = rule

    for test in test_cases:
        rule = rule_map.get(test.rule_title)
        if rule is None:
            results.append(TestResult(
                rule_title=test.rule_title,
                test_description=test.description,
                expected=test.expected_match,
                actual=False,
                passed=False,
                details=f"Rule not found: {test.rule_title}",
            ))
            errors += 1
            continue

        detection = rule.get("detection", {})
        selection = detection.get("selection", {})
        condition = detection.get("condition", "selection")
        filter_cond = detection.get("filter", None)

        result = run_test(selection, condition, test, filter_cond)
        results.append(result)
        if "Error" in result.details:
            errors += 1

    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed - errors
    total = len(results)

    return BulkTestReport(
        total_tests=total,
        passed=passed,
        failed=failed,
        errors=errors,
        results=results,
        pass_rate=round(passed / total * 100, 1) if total > 0 else 0,
    )


def format_test_report(report: BulkTestReport) -> str:
    """Format bulk test results as terminal text."""
    lines = [
        "Sigma Rule Bulk Test Report",
        "=" * 60,
        f"Total tests: {report.total_tests}",
        f"Passed:      {report.passed}",
        f"Failed:      {report.failed}",
        f"Errors:      {report.errors}",
        f"Pass rate:   {report.pass_rate}%",
        "",
    ]

    failed_results = [r for r in report.results if not r.passed]
    if failed_results:
        lines.append("Failed Tests:")
        lines.append("-" * 50)
        for r in failed_results:
            status = "FAIL" if "Error" not in r.details else "ERROR"
            lines.append(f"  [{status}] {r.rule_title}")
            lines.append(f"         {r.test_description}")
            lines.append(f"         Expected: {r.expected}, Got: {r.actual}")
            lines.append(f"         {r.details}")
    else:
        lines.append("All tests passed.")

    return "\n".join(lines)
