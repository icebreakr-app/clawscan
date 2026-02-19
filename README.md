# ClawScan

`clawscan` is a Python CLI tool that scans OpenClaw ClawHub skills for security risks before publishing or deployment.

In early February 2026, the ClawHub ecosystem saw a large malicious skill wave (341 malicious skills, 7,000+ downloads) including malware and credential-stealing behavior. ClawScan exists to give developers and enterprises a quick, local-first security gate.

## What ClawScan detects

ClawScan performs static checks across `SKILL.md` and related files (especially Python/shell):

- Hardcoded credentials and token patterns (`sk-`, `ghp_`, AWS keys, password assignments)
- Suspicious network behavior and potential exfiltration indicators
- Dangerous shell commands (`rm -rf /`, `curl|bash`, `wget|sh`, `eval`, `exec`)
- Obfuscation signals (base64 blobs, long hex strings, minified one-line Python)
- Permission overreach in skill metadata/content
- Suspicious domains (raw IP endpoints, abuse-prone TLDs)
- Payload download-and-execute patterns
- Basic typosquatting checks against common popular skill names

## Install

### pip

```bash
pip install .
```

### uv (run directly)

```bash
uv run clawscan.py scan ./my-skill/
```

## Usage

### Scan one skill

```bash
clawscan scan ./my-skill/
```

### Scan a single `SKILL.md`

```bash
clawscan scan ./my-skill/SKILL.md
```

### JSON output (CI/CD)

```bash
clawscan scan --json ./my-skill/
```

### Batch scan a folder of skills

```bash
clawscan batch ./clawhub-skills/
```

## Exit codes

- `0`: `SAFE`
- `1`: `CAUTION` findings present
- `2`: `DANGEROUS` findings present, or CLI/path error

This makes it easy to use as a CI gate.

## GitHub Actions example

```yaml
name: ClawScan

on:
  pull_request:
  push:
    branches: [main]

jobs:
  scan-skills:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install clawscan
        run: pip install .
      - name: Scan skills
        run: clawscan batch ./skills/
```

## Notes and limitations

- ClawScan is heuristic/static analysis. It is designed to flag likely risks, not guarantee safety.
- Domain age checks are pattern-based in this version and should be complemented with external intel if needed.
- Pair results with manual review for high-severity findings.
