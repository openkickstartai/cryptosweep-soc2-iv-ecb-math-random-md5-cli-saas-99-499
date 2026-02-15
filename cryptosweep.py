#!/usr/bin/env python3
"""CryptoSweep — Detect cryptographic misuses before attackers do."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

from rules import RULES

EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go",
    ".rb", ".php", ".cs", ".rs", ".c", ".cpp", ".kt", ".swift",
}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv", "vendor", "dist"}
SEV_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def scan_file(filepath, min_severity="LOW"):
    findings = []
    min_rank = SEV_RANK.get(min_severity, 0)
    try:
        lines = Path(filepath).read_text(errors="ignore").splitlines()
    except OSError:
        return findings
    for i, line in enumerate(lines, 1):
        for rule in RULES:
            if SEV_RANK.get(rule["severity"], 0) < min_rank:
                continue
            if re.search(rule["pattern"], line):
                findings.append({
                    "rule_id": rule["id"], "name": rule["name"],
                    "severity": rule["severity"], "cwe": rule["cwe"],
                    "file": str(filepath), "line": i,
                    "code": line.strip()[:120],
                    "description": rule["description"], "fix": rule["fix"],
                })
    return findings


def scan_path(target, min_severity="LOW"):
    target = Path(target)
    if target.is_file():
        return scan_file(target, min_severity)
    findings = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if Path(f).suffix in EXTENSIONS:
                findings.extend(scan_file(os.path.join(root, f), min_severity))
    return findings


def to_sarif(findings):
    results = []
    for f in findings:
        level = "error" if f["severity"] in ("HIGH", "CRITICAL") else "warning"
        results.append({"ruleId": f["rule_id"], "level": level,
            "message": {"text": f"{f['description']} Fix: {f['fix']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": f["line"]}}}]})
    driver = {"name": "CryptoSweep", "version": "1.0.0",
        "rules": [{"id": r["id"], "shortDescription": {"text": r["name"]}} for r in RULES]}
    sarif = {"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}
    return json.dumps(sarif, indent=2)


def format_text(findings):
    if not findings:
        return "\u2705 No cryptographic misuses found!"
    icons = {"CRITICAL": "\U0001f534", "HIGH": "\U0001f7e0", "MEDIUM": "\U0001f7e1", "LOW": "\u26aa"}
    lines = []
    for f in findings:
        lines.append(f'{icons.get(f["severity"], "?")} [{f["rule_id"]}] {f["name"]} ({f["severity"]})')
        lines.append(f'  {f["file"]}:{f["line"]}')
        lines.append(f'  {f["code"]}')
        lines.append(f'  Fix: {f["fix"]}\n')
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(prog="cryptosweep", description="Cryptographic misuse scanner")
    p.add_argument("path", help="File or directory to scan")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default="LOW")
    p.add_argument("--output", "-o", help="Write report to file")
    p.add_argument("--exit-code", action="store_true", help="Exit 1 if findings exist")
    args = p.parse_args()
    findings = scan_path(args.path, args.severity)
    if args.format == "json":
        out = json.dumps(findings, indent=2)
    elif args.format == "sarif":
        out = to_sarif(findings)
    else:
        out = format_text(findings)
        out += f"\n\nFound {len(findings)} issue(s)"
        crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
        if crit:
            out += f" ({crit} CRITICAL)"
    if args.output:
        Path(args.output).write_text(out)
        print(f"Report saved to {args.output}")
    else:
        print(out)
    if args.exit_code and findings:
        sys.exit(1)


if __name__ == "__main__":
    main()
