"""Sigma rule deduplication -- detects overlapping or duplicate detection rules."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class DuplicateGroup:
    fingerprint: str
    rules: list[DuplicateEntry] = field(default_factory=list)

    @property
    def is_duplicate(self) -> bool:
        return len(self.rules) > 1


@dataclass
class DuplicateEntry:
    path: str
    title: str
    rule_id: str
    similarity: float = 1.0


@dataclass
class DeduplicationReport:
    total_rules: int
    unique_rules: int
    duplicate_groups: list[DuplicateGroup]
    exact_duplicates: int
    near_duplicates: int


def _normalize_detection(detection: dict) -> str:
    normalized = {}
    for key, value in sorted(detection.items()):
        if key == "condition":
            normalized[key] = value.strip().lower()
        elif isinstance(value, dict):
            normalized[key] = {k: sorted(v) if isinstance(v, list) else v
                               for k, v in sorted(value.items())}
        elif isinstance(value, list):
            normalized[key] = sorted(str(v) for v in value)
        else:
            normalized[key] = value
    return str(normalized)


def _fingerprint(detection: dict) -> str:
    norm = _normalize_detection(detection)
    return hashlib.sha256(norm.encode()).hexdigest()[:16]


def _detection_fields(detection: dict) -> set[str]:
    fields = set()
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            fields.update(value.keys())
    return fields


def _detection_values(detection: dict) -> set[str]:
    values = set()
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            for v in value.values():
                if isinstance(v, list):
                    values.update(str(item) for item in v)
                else:
                    values.add(str(v))
    return values


def _similarity(det_a: dict, det_b: dict) -> float:
    fields_a = _detection_fields(det_a)
    fields_b = _detection_fields(det_b)
    if not fields_a and not fields_b:
        return 1.0
    field_overlap = len(fields_a & fields_b) / max(len(fields_a | fields_b), 1)

    values_a = _detection_values(det_a)
    values_b = _detection_values(det_b)
    if not values_a and not values_b:
        return field_overlap
    value_overlap = len(values_a & values_b) / max(len(values_a | values_b), 1)

    return 0.4 * field_overlap + 0.6 * value_overlap


def find_duplicates(
    rules_dir: Path,
    similarity_threshold: float = 0.75,
) -> DeduplicationReport:
    rule_files = sorted(rules_dir.rglob("*.yml"))

    parsed_rules: list[tuple[Path, dict]] = []
    for path in rule_files:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                rule = yaml.safe_load(fh)
            if isinstance(rule, dict) and "detection" in rule:
                parsed_rules.append((path, rule))
        except (yaml.YAMLError, IOError):
            continue

    exact_groups: dict[str, DuplicateGroup] = {}
    for path, rule in parsed_rules:
        detection = rule.get("detection", {})
        fp = _fingerprint(detection)
        if fp not in exact_groups:
            exact_groups[fp] = DuplicateGroup(fingerprint=fp)
        exact_groups[fp].rules.append(DuplicateEntry(
            path=str(path),
            title=rule.get("title", "<untitled>"),
            rule_id=rule.get("id", ""),
            similarity=1.0,
        ))

    near_groups: list[DuplicateGroup] = []
    checked = set()
    for i, (path_a, rule_a) in enumerate(parsed_rules):
        det_a = rule_a.get("detection", {})
        for j, (path_b, rule_b) in enumerate(parsed_rules):
            if i >= j:
                continue
            pair_key = (str(path_a), str(path_b))
            if pair_key in checked:
                continue
            checked.add(pair_key)

            fp_a = _fingerprint(det_a)
            fp_b = _fingerprint(rule_b.get("detection", {}))
            if fp_a == fp_b:
                continue

            sim = _similarity(det_a, rule_b.get("detection", {}))
            if sim >= similarity_threshold:
                near_groups.append(DuplicateGroup(
                    fingerprint=f"near-{fp_a}-{fp_b}",
                    rules=[
                        DuplicateEntry(
                            path=str(path_a),
                            title=rule_a.get("title", ""),
                            rule_id=rule_a.get("id", ""),
                            similarity=sim,
                        ),
                        DuplicateEntry(
                            path=str(path_b),
                            title=rule_b.get("title", ""),
                            rule_id=rule_b.get("id", ""),
                            similarity=sim,
                        ),
                    ],
                ))

    all_groups = [g for g in exact_groups.values() if g.is_duplicate] + near_groups

    return DeduplicationReport(
        total_rules=len(parsed_rules),
        unique_rules=len(exact_groups),
        duplicate_groups=all_groups,
        exact_duplicates=sum(1 for g in exact_groups.values() if g.is_duplicate),
        near_duplicates=len(near_groups),
    )


def print_dedup_report(report: DeduplicationReport) -> None:
    print("=" * 70)
    print("  RULE DEDUPLICATION REPORT")
    print("=" * 70)
    print(f"  Total rules scanned:  {report.total_rules}")
    print(f"  Unique detections:    {report.unique_rules}")
    print(f"  Exact duplicate sets: {report.exact_duplicates}")
    print(f"  Near-duplicate pairs: {report.near_duplicates}")

    if not report.duplicate_groups:
        print("\n  No duplicates found.")
        print("=" * 70)
        return

    print()
    for i, group in enumerate(report.duplicate_groups, 1):
        is_exact = not group.fingerprint.startswith("near-")
        label = "EXACT" if is_exact else "NEAR"
        print(f"  [{label}] Group {i}:")
        for entry in group.rules:
            sim_str = f" ({entry.similarity:.0%})" if not is_exact else ""
            print(f"    - {entry.title}{sim_str}")
            print(f"      {entry.path}")
        print()

    print("=" * 70)
