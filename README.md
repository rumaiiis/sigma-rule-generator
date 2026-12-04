# Sigma Rule Generator

[![CI](https://github.com/rumaiiis/sigma-rule-generator/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/sigma-rule-generator/actions/workflows/ci.yml)

> **Status:** v0.1.0 -- Auto-generate Sigma detection rules from event samples, 30+ tests passing

Auto-generate Sigma detection rules from Windows event log samples, attack simulation output, or manual field specifications. Bridges the gap between attack execution and detection creation.

## Overview

Detection engineers spend significant time manually writing Sigma rules after observing attack behavior. This tool automates the initial rule creation by parsing event samples, extracting high-value detection fields, generating valid Sigma YAML, and optionally enriching rules with MITRE ATT&CK technique mappings.

The generated rules serve as a starting point. Review, tune thresholds, add exclusions, and validate against your environment before deploying to production.

## Features

- Parse event samples from JSON, EVTX XML, or CSV
- Auto-detect log source category (process creation, network, file, registry, DNS, image load)
- Extract high-value detection fields per category with noise filtering
- Generate valid Sigma rules with proper logsource, detection, and metadata
- Template-based generation for 6 event categories
- Auto-suggest MITRE ATT&CK technique IDs (14 techniques, pattern-matched)
- Rule validation: UUID format, required fields, logsource, detection logic, condition references
- Batch generation from directories of event files
- Severity auto-scoring based on detection specificity

## Architecture

```
Event Samples (JSON/XML/CSV)
        |
    [Parser] -- format detection, multi-format support
        |
    [Extractor] -- category detection, field extraction, noise filter
        |
    [Generator] -- RuleSpec creation, YAML rendering
        |
    [Enricher] -- ATT&CK pattern matching, tag injection
        |
    [Validator] -- structure checks, logsource, condition logic
        |
    Sigma YAML Rules
```

## Installation

```bash
git clone https://github.com/rumaiiis/sigma-rule-generator.git
cd sigma-rule-generator
pip install -e .
```

## Usage

### Generate a rule from event samples

```bash
# Generate from a JSON event file
sigma-gen generate --input samples/process_creation.json

# Generate with custom title and auto ATT&CK enrichment
sigma-gen generate --input events.json --title "Encoded PowerShell Execution" --enrich

# Save output to file
sigma-gen generate --input events.json -o rules/powershell-encoded.yml --enrich
```

### Validate a Sigma rule

```bash
sigma-gen validate --input rules/my-rule.yml
```

### Enrich with ATT&CK techniques

```bash
# Show suggestions
sigma-gen enrich --input rules/my-rule.yml

# Apply tags directly
sigma-gen enrich --input rules/my-rule.yml --apply
```

### Batch generate from multiple files

```bash
sigma-gen batch --input-dir ./event-samples/ --output-dir ./generated-rules/ --enrich
```

## Supported Event Categories

| Category | EventID (Sysmon) | Key Fields |
| --- | --- | --- |
| Process Creation | 1 | CommandLine, Image, ParentImage, User |
| Network Connection | 3 | DestinationIp, DestinationPort, Image |
| File Event | 11 | TargetFilename, Image |
| Registry Event | 13 | TargetObject, Details, Image |
| DNS Query | 22 | QueryName, Image |
| Image Load | 7 | ImageLoaded, Image, Signed |

## ATT&CK Technique Coverage

The enricher pattern-matches against 14 MITRE ATT&CK techniques:

| Tactic | Techniques |
| --- | --- |
| Execution | T1059.001 (PowerShell), T1059.003 (Cmd) |
| Persistence | T1053.005 (Scheduled Task), T1547.001 (Registry Run Keys) |
| Defense Evasion | T1070.004 (File Deletion), T1218.010 (Regsvr32), T1218.011 (Rundll32), T1027 (Obfuscation), T1055 (Process Injection) |
| Credential Access | T1003.001 (LSASS Memory) |
| Discovery | T1082 (System Info), T1046 (Network Scan) |
| Lateral Movement | T1021.002 (SMB/Admin Shares) |
| C2 | T1071.001 (Web Protocols) |

## Limitations

1. **Starting point, not production-ready.** Generated rules need manual review, tuning, and false positive exclusions before deployment.

2. **Pattern-based ATT&CK mapping.** Technique suggestions use regex matching, not behavioral analysis. High-confidence matches are reliable, low-confidence ones need human review.

3. **Sysmon-focused.** Category detection works best with Sysmon event formats. Other Windows event sources (Security, PowerShell) need explicit category flags.

4. **No Sigma compilation.** This tool generates Sigma YAML. Use pySigma or sigmac for conversion to target SIEM query languages.

## See Also

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rules with multi-SIEM conversion
- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for detecting LLM-powered offensive agents
- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage tool for Windows event logs

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
