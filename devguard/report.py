"""JSON and SARIF report serializers."""

from __future__ import annotations

import json
from .scanner import Finding, RULES


def to_json(findings: list[Finding]) -> str:
    return json.dumps([finding.to_dict() for finding in findings], indent=2, ensure_ascii=False)


def to_sarif(findings: list[Finding]) -> str:
    rules = [
        {"id": rule_id, "shortDescription": {"text": data[1]},
         "help": {"text": data[2]}}
        for rule_id, data in RULES.items()
    ]
    results = []
    for finding in findings:
        results.append({
            "ruleId": finding.rule_id,
            "level": "error" if finding.severity == "high" else "warning",
            "message": {"text": finding.message + ". " + finding.remediation},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": finding.path},
                "region": {"startLine": finding.line}
            }}]
        })
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "DevGuard", "version": "1.0.0", "rules": rules}},
                  "results": results}]
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
