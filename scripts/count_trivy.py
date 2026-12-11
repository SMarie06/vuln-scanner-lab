import json, os
p = os.path.join(os.environ["HOME"], "vuln-scanner-lab", "runs", os.environ["RUN_ID"], "trivy.json")
d = json.load(open(p))
vulns = [v for r in d.get("Results", []) for v in r.get("Vulnerabilities", [])]
print("Total:", len(vulns))
for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
    print(s, sum(1 for v in vulns if v.get("Severity") == s))
