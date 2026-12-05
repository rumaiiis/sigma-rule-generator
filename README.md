# Sigma Rule Generator

[![CI](https://github.com/rumaiiis/sigma-rule-generator/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/sigma-rule-generator/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/sigma-rule-generator/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/sigma-rule-generator/actions/workflows/codeql.yml)

Feed it event samples, get Sigma rules back. Parses JSON, XML, or CSV event logs, pulls out the fields that matter, and writes valid Sigma YAML with ATT&CK tags.

Built to speed up the loop between running an attack simulation and having a detection ready for review.

## How it works

```
Event sample (JSON/XML/CSV)
  -> Parser identifies format
  -> Extractor picks category + high-value fields
  -> Generator writes Sigma YAML
  -> Enricher suggests ATT&CK technique tags
  -> Validator checks structure before you ship it
```

The output is a starting point. You still need to tune thresholds, add exclusions, and test against your environment.

## Install

```bash
git clone https://github.com/rumaiiis/sigma-rule-generator.git
cd sigma-rule-generator
pip install -e .
```

## Usage

```bash
# basic: generate from a Sysmon process creation sample
sigma-gen generate --input samples/process_creation.json

# with a title and ATT&CK enrichment
sigma-gen generate --input events.json --title "Encoded PowerShell Execution" --enrich

# save to file
sigma-gen generate --input events.json -o rules/powershell-encoded.yml --enrich

# batch: process a whole directory of event samples
sigma-gen batch --input-dir ./event-samples/ --output-dir ./generated-rules/ --enrich

# validate an existing rule
sigma-gen validate --input rules/my-rule.yml

# enrich: suggest ATT&CK tags for an existing rule
sigma-gen enrich --input rules/my-rule.yml         # preview
sigma-gen enrich --input rules/my-rule.yml --apply  # write tags into the rule
```


## Docker

```bash
docker build -t rumaiiis/sigma-rule-generator .
docker run --rm rumaiiis/sigma-rule-generator --help
```

## Sample output

```text
$ sigma-gen generate --input samples/process_creation.json --enrich
[+] Detected format: JSON (Sysmon EventID 1)
[+] Category: process_creation
[+] Extracted fields: CommandLine, Image, ParentImage, User
[+] ATT&CK enrichment: T1059.001 (PowerShell) -- confidence: high
[*] Generated rule:

title: Suspicious PowerShell Encoded Command
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: '-enc'
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1059.001

$ sigma-gen score --input rules/powershell-encoded.yml
[+] Quality score: 82/100 (Grade: B)
    Completeness:  34/40  (missing: falsepositives field)
    Specificity:   28/35  (could narrow ParentImage)
    ATT&CK:        20/25  (technique mapped, tactic present)
```

## Supported categories

Works best with Sysmon events. Other sources (Security log, PowerShell Operational) work but may need an explicit `--category` flag.

| Category | Sysmon EventID | Fields it extracts |
|----------|----------------|--------------------|
| Process Creation | 1 | CommandLine, Image, ParentImage, User |
| Network Connection | 3 | DestinationIp, DestinationPort, Image |
| File Event | 11 | TargetFilename, Image |
| Registry Event | 13 | TargetObject, Details, Image |
| DNS Query | 22 | QueryName, Image |
| Image Load | 7 | ImageLoaded, Image, Signed |

## ATT&CK enrichment

Pattern-matches against 14 techniques across execution, persistence, defence evasion, credential access, discovery, lateral movement, and C2. High-confidence matches (PowerShell with `-enc`, LSASS access, scheduled tasks) are reliable. Lower-confidence ones flag for review.

## Limitations

- **Not production-ready out of the box.** Generated rules are a draft. Review before deploying.
- **ATT&CK mapping is regex-based**, not behavioural. Good for common patterns, not for novel TTPs.
- **Generates Sigma YAML only.** Use pySigma for conversion to KQL, SPL, or Lucene.

## See also

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rules with multi-SIEM conversion
- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for detecting LLM-powered offensive agents
- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage tool for Windows event logs

## Author

**Rumais PP** -- Detection Engineer & Incident Responder -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
