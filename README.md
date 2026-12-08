# DevGuard Security Scanner

A lightweight static security scanner for Python projects. It checks source code for risky patterns, reports exact file and line locations, and exports findings as JSON or SARIF 2.1.0 for CI/code-scanning workflows.

## Features

- Detects likely hard-coded credentials and API tokens
- Flags dangerous dynamic execution (`eval`, `exec`)
- Finds risky subprocess usage (`shell=True`) and unsafe deserialization (`pickle.loads`)
- Warns about weak cryptographic hashes (MD5/SHA-1)
- Skips virtual environments, caches, build output and dependency folders
- Configurable severity threshold and JSON/SARIF output
- Deterministic results and a test suite; Python 3.10+, no runtime dependencies

> This is a heuristic source-code scanner, not a replacement for code review, dependency auditing, secret rotation, or a full SAST platform. Findings require human validation.

## Quick start

```bash
git clone https://github.com/animesnikgejmer35-ux/DevGuard-Security-Scanner.git
cd DevGuard-Security-Scanner
python -m devguard scan .
```

Export machine-readable findings:

```bash
python -m devguard scan . --format json --output devguard-report.json
python -m devguard scan . --format sarif --output devguard.sarif
```

Fail CI when findings meet a severity threshold:

```bash
python -m devguard scan . --min-severity high
```

## Rules

| Rule | Severity | What it checks |
|---|---|---|
| DG001 | high | Hard-coded credential-like assignments |
| DG002 | high | Dynamic code execution with `eval` or `exec` |
| DG003 | high | `subprocess` call with `shell=True` |
| DG004 | high | Unsafe `pickle.loads` deserialization |
| DG005 | medium | Weak MD5/SHA-1 digest use |
| DG006 | medium | TLS certificate verification disabled |

## Development

```bash
python -m unittest discover -s tests -v
```

## GitHub Actions

Add a workflow that runs `python -m devguard scan . --format sarif --output devguard.sarif` and uploads the SARIF artifact with GitHub's code-scanning upload action. Review the report before treating heuristic matches as vulnerabilities.

## License

MIT
