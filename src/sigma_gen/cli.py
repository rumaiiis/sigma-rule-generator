"""Command-line interface for sigma-rule-generator."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from sigma_gen.compiler import compile_to_all, print_compiled
from sigma_gen.dedup import find_duplicates, print_dedup_report
from sigma_gen.enricher import enrich_rule, suggest_techniques
from sigma_gen.generator import generate_from_events
from sigma_gen.parser import parse_file
from sigma_gen.quality import score_rule
from sigma_gen.reporter import generate_batch_report
from sigma_gen.validator import validate_file, validate_yaml


def cmd_generate(args: argparse.Namespace) -> None:
    """Generate a Sigma rule from event samples."""
    events = parse_file(args.input)
    if not events:
        print(f"No events found in {args.input}")
        sys.exit(1)

    print(f"Parsed {len(events)} events from {args.input}")

    rule_yaml = generate_from_events(
        events,
        category=args.category,
        title=args.title,
    )

    if args.enrich:
        rule_yaml = enrich_rule(rule_yaml)

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rule_yaml, encoding="utf-8")
        print(f"Rule written to {args.output}")
    else:
        print("\n--- Generated Sigma Rule ---\n")
        print(rule_yaml)

    result = validate_yaml(rule_yaml)
    if result.valid:
        print("Validation: PASS")
    else:
        print("Validation: FAIL")
        for err in result.errors:
            print(f"  ERROR: {err}")
    for warn in result.warnings:
        print(f"  WARN: {warn}")

    quality = score_rule(rule_yaml)
    print(f"\nQuality: {quality['overall']}/100 (grade {quality['grade']})")
    print(f"  Completeness: {quality['completeness']}/100")
    print(f"  Specificity:  {quality['specificity']}/100")
    print(f"  ATT&CK coverage: {quality['coverage']}/100")


def cmd_validate(args: argparse.Namespace) -> None:
    """Validate a Sigma rule file."""
    result = validate_file(args.input)
    if result.valid:
        print(f"PASS: {args.input}")
    else:
        print(f"FAIL: {args.input}")
        for err in result.errors:
            print(f"  ERROR: {err}")

    for warn in result.warnings:
        print(f"  WARN: {warn}")

    sys.exit(0 if result.valid else 1)


def cmd_enrich(args: argparse.Namespace) -> None:
    """Enrich a Sigma rule with ATT&CK technique suggestions."""
    text = Path(args.input).read_text(encoding="utf-8")
    suggestions = suggest_techniques(text)

    if not suggestions:
        print("No ATT&CK technique suggestions found.")
        return

    print(f"ATT&CK technique suggestions for {args.input}:\n")
    for m in suggestions:
        print(f"  {m.technique_id} ({m.technique_name}) -- {m.tactic} [confidence: {m.confidence:.0%}]")

    if args.apply:
        enriched = enrich_rule(text)
        Path(args.input).write_text(enriched, encoding="utf-8")
        print(f"\nTags applied to {args.input}")


def cmd_score(args: argparse.Namespace) -> None:
    """Score a Sigma rule's quality."""
    text = Path(args.input).read_text(encoding="utf-8")
    quality = score_rule(text)
    print(f"Quality score for {args.input}:")
    print(f"  Overall:      {quality['overall']}/100 (grade {quality['grade']})")
    print(f"  Completeness: {quality['completeness']}/100")
    print(f"  Specificity:  {quality['specificity']}/100")
    print(f"  ATT&CK:       {quality['coverage']}/100")

    if quality['overall'] < 50:
        print("\nSuggestions:")
        if quality['completeness'] < 60:
            print("  - Add missing fields: references, falsepositives, author, date")
        if quality['specificity'] < 60:
            print("  - Add more detection fields or filter conditions")
        if quality['coverage'] < 50:
            print("  - Add ATT&CK technique tags and tactic tags")


def cmd_batch(args: argparse.Namespace) -> None:
    """Generate rules from multiple input files."""
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    files = list(input_dir.glob("*.json")) + list(input_dir.glob("*.xml")) + list(input_dir.glob("*.csv"))
    if not files:
        print(f"No event files found in {input_dir}")
        sys.exit(1)

    print(f"Processing {len(files)} files...")
    generated = 0
    batch_results: list[dict] = []

    for f in sorted(files):
        entry: dict = {"filename": f.name, "events": 0, "category": "", "generated": False, "validated": False, "attack_tags": [], "fields": 0, "quality": None, "error": None}
        try:
            events = parse_file(str(f))
            entry["events"] = len(events)
            if not events:
                print(f"  SKIP {f.name}: no events")
                batch_results.append(entry)
                continue

            rule_yaml = generate_from_events(events)
            if args.enrich:
                rule_yaml = enrich_rule(rule_yaml)

            out_path = output_dir / f"{f.stem}.yml"
            out_path.write_text(rule_yaml, encoding="utf-8")
            generated += 1
            entry["generated"] = True

            vr = validate_yaml(rule_yaml)
            entry["validated"] = vr.valid

            entry["quality"] = score_rule(rule_yaml)

            import yaml
            try:
                parsed = yaml.safe_load(rule_yaml)
                entry["category"] = parsed.get("logsource", {}).get("category", "unknown")
                entry["attack_tags"] = [t for t in parsed.get("tags", []) if t.startswith("attack.t")]
                det = parsed.get("detection", {})
                entry["fields"] = sum(len(v) if isinstance(v, list) else 1 for k, v in det.items() if k != "condition")
            except Exception:
                pass

            q = entry["quality"]
            print(f"  OK {f.name} -> {out_path.name} [quality: {q['overall']}/100 {q['grade']}]")
        except Exception as exc:
            entry["error"] = str(exc)
            print(f"  FAIL {f.name}: {exc}")
        batch_results.append(entry)

    report_path = generate_batch_report(batch_results, output_dir)
    print(f"\nGenerated {generated}/{len(files)} rules in {output_dir}")
    print(f"Report: {report_path}")


def cmd_compile(args: argparse.Namespace) -> None:
    """Compile a Sigma rule to multiple SIEM query languages."""
    text = Path(args.input).read_text(encoding="utf-8")
    results = compile_to_all(text)

    if args.platform:
        platforms = [p.strip() for p in args.platform.split(",")]
        results = {k: v for k, v in results.items() if k in platforms}

    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for platform, result in results.items():
            ext = {"spl": ".spl", "kql": ".kql", "lucene": ".lucene"}.get(platform, ".txt")
            path = out / f"{Path(args.input).stem}{ext}"
            path.write_text(result.query, encoding="utf-8")
            print(f"  {platform.upper()} -> {path}")
    else:
        print_compiled(results)


def cmd_dedup(args: argparse.Namespace) -> None:
    """Find duplicate or near-duplicate rules in a directory."""
    rules_dir = Path(args.rules_dir)
    if not rules_dir.is_dir():
        print(f"Not a directory: {rules_dir}")
        sys.exit(1)

    report = find_duplicates(rules_dir, similarity_threshold=args.threshold)
    print_dedup_report(report)


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog="sigma-gen",
        description="Auto-generate Sigma detection rules from event samples",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Generate a Sigma rule from a JSON event log
  sigma-gen generate -i ./events/sysmon_process_create.json -o ./rules/proc_create.yml

  # Generate with ATT&CK enrichment and a custom title
  sigma-gen generate -i ./events/dns_queries.json -o ./rules/dns.yml --enrich \\
      -t "Suspicious DNS Query to Known C2 Domain"

  # Force a specific logsource category
  sigma-gen generate -i ./events/auth_failures.csv -c authentication \\
      -o ./rules/brute_force.yml

  # Validate an existing Sigma rule for structural errors
  sigma-gen validate -i ./rules/lateral_movement.yml

  # Suggest ATT&CK techniques for a rule and preview matches
  sigma-gen enrich -i ./rules/proc_create.yml

  # Apply ATT&CK tags directly into the rule file
  sigma-gen enrich -i ./rules/proc_create.yml --apply

  # Batch generate rules from a directory of event samples
  sigma-gen batch --input-dir ./case-events --output-dir ./generated-rules --enrich

  # Verbose output for debugging parse issues
  sigma-gen -v generate -i ./events/malformed.xml -o ./rules/debug.yml
""",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    gen_parser = subparsers.add_parser("generate", help="Generate a Sigma rule from events")
    gen_parser.add_argument("--input", "-i", required=True, help="Input event file (JSON, XML, CSV)")
    gen_parser.add_argument("--output", "-o", help="Output rule file path")
    gen_parser.add_argument("--category", "-c", help="Force logsource category")
    gen_parser.add_argument("--title", "-t", help="Custom rule title")
    gen_parser.add_argument("--enrich", action="store_true", help="Auto-add ATT&CK tags")

    val_parser = subparsers.add_parser("validate", help="Validate a Sigma rule")
    val_parser.add_argument("--input", "-i", required=True, help="Sigma rule YAML file")

    enrich_parser = subparsers.add_parser("enrich", help="Suggest ATT&CK techniques")
    enrich_parser.add_argument("--input", "-i", required=True, help="Sigma rule YAML file")
    enrich_parser.add_argument("--apply", action="store_true", help="Apply tags to the rule file")

    score_parser = subparsers.add_parser("score", help="Score rule quality")
    score_parser.add_argument("--input", "-i", required=True, help="Sigma rule YAML file")

    batch_parser = subparsers.add_parser("batch", help="Batch generate rules")
    batch_parser.add_argument("--input-dir", required=True, help="Directory of event files")
    batch_parser.add_argument("--output-dir", required=True, help="Output directory for rules")
    batch_parser.add_argument("--enrich", action="store_true", help="Auto-add ATT&CK tags")

    compile_parser = subparsers.add_parser("compile", help="Compile rule to SPL/KQL/Lucene")
    compile_parser.add_argument("--input", "-i", required=True, help="Sigma rule YAML file")
    compile_parser.add_argument("--platform", "-p", help="Platforms: spl,kql,lucene (default: all)")
    compile_parser.add_argument("--output-dir", "-o", help="Write compiled queries to directory")

    dedup_parser = subparsers.add_parser("dedup", help="Find duplicate rules")
    dedup_parser.add_argument("--rules-dir", required=True, help="Directory of Sigma rules")
    dedup_parser.add_argument("--threshold", type=float, default=0.75,
                              help="Similarity threshold for near-duplicates (default: 0.75)")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    commands = {
        "generate": cmd_generate,
        "validate": cmd_validate,
        "enrich": cmd_enrich,
        "score": cmd_score,
        "batch": cmd_batch,
        "compile": cmd_compile,
        "dedup": cmd_dedup,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
