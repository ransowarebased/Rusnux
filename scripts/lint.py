"""Run the Linux-style Rust lint profile on the unified ARM64 kernel."""

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "target" / "lint"
TARGET = "aarch64-unknown-none"


def check(board: str) -> bool:
    report = REPORTS / f"{board}.log"
    command = [
        "cargo", "clippy", "--workspace", "--locked", "--target", TARGET,
        "--message-format=json", "--", "-Wmissing-docs",
    ]
    counts = Counter()
    with report.open("w", encoding="utf-8") as output:
        with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                              text=True, encoding="utf-8") as proc:
            for line in proc.stdout:
                event = json.loads(line)
                if event["reason"] != "compiler-message":
                    continue
                msg = event["message"]
                rendered = msg["rendered"] or msg["message"]
                print(rendered, file=output)
                if msg["level"] == "warning":
                    code = (msg.get("code") or {}).get("code", "other")
                    counts[code] += 1
                elif msg["level"] == "error":
                    print(rendered, file=sys.stderr)
            status = proc.wait()
    print(f"{board}: {counts.total()} warnings ({counts['missing_docs']} missing_docs)")
    print(f"Report: {report}")
    return status == 0


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    return 0 if check("arm64") else 1


if __name__ == "__main__":
    sys.exit(main())
