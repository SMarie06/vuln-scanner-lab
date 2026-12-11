# Local Vulnerability Triage & LLM Audit Lab

A privacy-focused vulnerability triage workflow built in Python that processes **Trivy** JSON scan output, reduces scanner noise, runs local inference via **Ollama** (`qwen3:4b`) on a Kali/Debian VM, and pairs automated triage with human-in-the-loop output auditing.

## Why This Project Exists
Raw vulnerability scans generate high volumes of duplicate findings, low-signal items, and advisories without an available fix (`FixedVersion: null`). Sending unedited scan dumps directly to an LLM can also waste context window, trigger timeouts on CPU-only VMs, or produce ungrounded/hallucinated remediation advice.

This project demonstrates how an entry-level SOC / Vulnerability Management analyst can:
- Keep scan telemetry local on a VM rather than uploading internal environment data to external services.
- Separate **actionable upgrades** (`FixedVersion` present) from **unpatched / monitoring items** (`FixedVersion: null` or `UNKNOWN` severity).
- **Audit LLM outputs against ground-truth JSON** before treating automated summaries as reliable.

## Architecture & Workflow
1. **Scan (`trivy`):** Export vulnerability findings as structured JSON into a timestamped run folder (`runs/<timestamp>/trivy.json`).
2. **Filter & Slice (`scripts/make_prompt.py`):** Deduplicate repeated package/CVE entries, filter relevant severities, and build a compact, rule-constrained prompt (`triage_prompt.txt`).
3. **Local Triage (`scripts/run_local_triage.py`):** Query the local Ollama API (`http://localhost:11434/api/chat`) using `qwen3:4b` with low temperature (`0.1`) and save `local_triage_report.md`.
4. **Analyst Audit (`examples/analyst_audit.md`):** Verify package names, versions, CVE IDs, and fixability claims against the ground-truth JSON.

## Repository Structure
```text
vuln-scanner-lab/
├── README.md
├── scripts/
│   ├── make_prompt.py
│   └── run_local_triage.py
├── runs/
│   └── <timestamp>/
│       ├── trivy.json
│       ├── triage_prompt.txt
│       └── local_triage_report.md
└── examples/
    ├── local_triage_report.md
    └── analyst_audit.md

