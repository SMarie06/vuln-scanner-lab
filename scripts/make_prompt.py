import json
import sys
from pathlib import Path

trivy_path = Path(sys.argv[1])
run_dir = trivy_path.parent
data = json.loads(trivy_path.read_text(encoding="utf-8"))

findings = []
seen = set()

for result in data.get("Results", []):
    target = result.get("Target", "unknown")
    for v in result.get("Vulnerabilities") or []:
        vuln_id = v.get("VulnerabilityID")
        pkg = v.get("PkgName")
        key = (vuln_id, pkg)
        if key in seen:
            continue
        seen.add(key)

        sev = v.get("Severity", "UNKNOWN")
        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
            findings.append({
                "Target": target,
                "PkgName": pkg,
                "InstalledVersion": v.get("InstalledVersion"),
                "FixedVersion": v.get("FixedVersion"),
                "VulnerabilityID": vuln_id,
                "Severity": sev,
                "Title": v.get("Title", "")[:140]
            })

slice_data = findings[:35]

prompt = f"""You are a Tier-1 SOC / Vulnerability Management Analyst.
Analyze ONLY the Trivy JSON findings provided below.
STRICT RULES:
- Only reference packages, versions, and CVEs explicitly present in the JSON below.
- Group actionable fixes by package upgrade (where FixedVersion is not null).
- Place items where FixedVersion is null into a separate "Monitoring / No Upstream Patch" section.
- Output clean Markdown with an Executive Summary, Prioritized Remediation Table, and Unpatched Risk Notes.

TRIVY FINDINGS JSON:
{json.dumps(slice_data, indent=2)}
"""

out_file = run_dir / "triage_prompt.txt"
out_file.write_text(prompt, encoding="utf-8")
print(f"Wrote {len(slice_data)} filtered findings to {out_file}")
