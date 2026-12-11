#!/usr/bin/env python3
import hashlib
import json
import sys
from pathlib import Path

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

def normalize_severity(raw_sev: str) -> str:
    s = str(raw_sev).upper().strip()
    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFORMATIONAL": "INFO",
        "INFORMATION": "INFO",
        "MODERATE": "MEDIUM"
    }
    normalized = mapping.get(s, s)
    return normalized if normalized in SEVERITY_RANK else "INFO"

def make_fingerprint(tool: str, rule_id: str, location: str, line: str = "") -> str:
    raw = f"{tool}|{rule_id}|{location}|{line}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]

def parse_semgrep(file_path: Path) -> list:
    if not file_path.exists():
        return []
    data = json.loads(file_path.read_text(encoding="utf-8"))
    findings = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        rule_id = item.get("check_id", "unknown-rule")
        path = item.get("path", "")
        line = str(item.get("start", {}).get("line", ""))
        
        findings.append({
            "id": make_fingerprint("semgrep", rule_id, path, line),
            "tool": "semgrep",
            "category": "SAST",
            "rule_id": rule_id,
            "severity": normalize_severity(extra.get("severity", "INFO")),
            "title": extra.get("message", rule_id),
            "location": f"{path}:{line}" if line else path,
            "evidence": extra.get("lines", "").strip(),
            "cwe": meta.get("cwe", []),
            "owasp": meta.get("owasp", [])
        })
    return findings

def parse_trivy(file_path: Path) -> list:
    if not file_path.exists():
        return []
    data = json.loads(file_path.read_text(encoding="utf-8"))
    findings = []
    for result in data.get("Results", []):
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities", []):
            vuln_id = vuln.get("VulnerabilityID", "unknown-cve")
            pkg = vuln.get("PkgName", "")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "none")
            
            findings.append({
                "id": make_fingerprint("trivy", vuln_id, f"{target}:{pkg}"),
                "tool": "trivy",
                "category": "SCA",
                "rule_id": vuln_id,
                "severity": normalize_severity(vuln.get("Severity", "INFO")),
                "title": vuln.get("Title") or f"{vuln_id} in {pkg}",
                "location": f"{target} ({pkg}@{installed})",
                "evidence": f"Installed: {installed} | Fixed in: {fixed}",
                "cwe": vuln.get("CweIDs", []),
                "owasp": []
            })
    return findings

def parse_zap(file_path: Path) -> list:
    if not file_path.exists():
        return []
    data = json.loads(file_path.read_text(encoding="utf-8"))
    findings = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            plugin_id = str(alert.get("pluginid", "unknown-zap"))
            risk_desc = alert.get("riskdesc", "Info").split()[0]
            instances = alert.get("instances", [])
            sample_uri = instances[0].get("uri", site.get("@name", "")) if instances else ""
            
            findings.append({
                "id": make_fingerprint("zap", plugin_id, sample_uri),
                "tool": "zap",
                "category": "DAST",
                "rule_id": f"ZAP-{plugin_id}",
                "severity": normalize_severity(risk_desc),
                "title": alert.get("name", "ZAP Alert"),
                "location": sample_uri,
                "evidence": f"Affected endpoints: {len(instances)} | Method: {instances[0].get('method', 'N/A') if instances else 'N/A'}",
                "cwe": [f"CWE-{alert['cweid']}"] if alert.get("cweid") and alert["cweid"] != "-1" else [],
                "owasp": []
            })
    return findings

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 triage_run.py <path_to_run_directory>")
        sys.exit(1)

    run_dir = Path(sys.argv[1]).expanduser().resolve()
    if not run_dir.is_dir():
        print(f"Error: {run_dir} is not a valid directory.")
        sys.exit(1)

    # 1. Parse available scanner outputs
    all_findings = []
    all_findings.extend(parse_semgrep(run_dir / "semgrep.json"))
    all_findings.extend(parse_trivy(run_dir / "trivy.json"))
    all_findings.extend(parse_zap(run_dir / "zap.json"))

    # 2. Deduplicate by deterministic fingerprint
    unique_findings = {f["id"]: f for f in all_findings}.values()

    # 3. Deterministic Triage: Sort by severity descending, filter out INFO noise
    triaged = sorted(
        [f for f in unique_findings if SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK["LOW"]],
        key=lambda x: SEVERITY_RANK[x["severity"]],
        reverse=True
    )

    # 4. Build summary metadata
    summary = {sev: 0 for sev in SEVERITY_RANK}
    for f in unique_findings:
        summary[f["severity"]] += 1

    output = {
        "run_directory": str(run_dir),
        "total_raw_findings": len(all_findings),
        "unique_findings_count": len(unique_findings),
        "actionable_count": len(triaged),
        "severity_breakdown": summary,
        "findings": triaged
    }

    out_path = run_dir / "triaged_findings.json"
    out_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"Success: Wrote {len(triaged)} actionable findings to {out_path}")

if __name__ == "__main__":
    main()

