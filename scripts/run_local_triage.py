import json
import sys
import urllib.request
from pathlib import Path

prompt_path = Path(sys.argv[1])
run_dir = prompt_path.parent
prompt_text = prompt_path.read_text(encoding="utf-8")

payload = {
    "model": "qwen3:4b",
    "messages": [
        {"role": "user", "content": prompt_text}
    ],
    "stream": False,
    "options": {
        "temperature": 0.1,
        "num_ctx": 4096
    }
}

req = urllib.request.Request(
    "http://localhost:11434/api/chat",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST"
)

print("Running local triage with qwen3:4b (may take 1-3 minutes on VM CPU)...")
with urllib.request.urlopen(req, timeout=300) as resp:
    result = json.loads(resp.read().decode("utf-8"))

report_content = result.get("message", {}).get("content", "")

if "</think>" in report_content:
    report_content = report_content.split("</think>")[-1].strip()

report_path = run_dir / "local_triage_report.md"
report_path.write_text(report_content, encoding="utf-8")
print(f"Saved report to {report_path}")
