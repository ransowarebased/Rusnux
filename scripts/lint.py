"""Run lint policy gates and the Linux-style Rust lint profile on Rusnux."""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "target" / "lint"
TARGET = "aarch64-unknown-none"

SKIP_DIRS = {".git", "target", "out"}
ALLOW_ATTR_RE = re.compile(r"#!?\[allow\(")
PATH_ATTR_RE = re.compile(r"#\[(?:cfg_attr\([^)]*,\s*)?path\s*=")
CLIPPY_ALLOW_RE = re.compile(r"^\s*allow-[a-z0-9-]+\s*=", re.IGNORECASE)


def iter_rust_files() -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith(".rs"):
                files.append(Path(dirpath) / name)
    return files


def check_policy() -> bool:
    """Reject #[allow(...)], .clippy.toml allow-* suppressions, and #[path = ...]."""
    violations: list[str] = []

    clippy_toml = ROOT / ".clippy.toml"
    if clippy_toml.exists():
        for lineno, raw in enumerate(
            clippy_toml.read_text(encoding="utf-8").splitlines(), 1
        ):
            line = raw.split("#", 1)[0]
            if CLIPPY_ALLOW_RE.search(line):
                violations.append(
                    f".clippy.toml:{lineno}: forbidden global suppression: {raw.strip()}"
                )

    for path in iter_rust_files():
        rel = path.relative_to(ROOT).as_posix()
        for lineno, raw in enumerate(
            path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1
        ):
            stripped = raw.strip()
            if stripped.startswith("//"):
                continue
            if ALLOW_ATTR_RE.search(stripped):
                violations.append(
                    f"{rel}:{lineno}: forbidden lint suppression: {stripped}"
                )
            if PATH_ATTR_RE.search(stripped):
                violations.append(
                    f"{rel}:{lineno}: forbidden #[path] attribute: {stripped}"
                )

    if violations:
        print(f"policy: FAILED ({len(violations)} violation(s))", file=sys.stderr)
        for item in violations:
            print(f"  {item}", file=sys.stderr)
        return False

    print("policy: PASS (0 #[allow], 0 .clippy.toml allow-*, 0 #[path])")
    return True


def check_clippy(board: str) -> bool:
    report = REPORTS / f"{board}.log"
    command = [
        "cargo", "clippy", "--workspace", "--locked", "--target", TARGET,
        "--message-format=json", "--", "-Wmissing-docs",
    ]
    counts = Counter()
    with report.open("w", encoding="utf-8") as output:
        with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                              text=True, encoding="utf-8") as proc:
            assert proc.stdout is not None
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
    top = ", ".join(f"{k}={v}" for k, v in counts.most_common(10))
    print(f"{board}: {counts.total()} warnings ({top or 'none'})")
    print(f"Report: {report}")
    return status == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--policy-only",
        action="store_true",
        help="Only run the fast static policy gate (no cargo clippy).",
    )
    args = parser.parse_args()

    policy_ok = check_policy()
    if args.policy_only:
        return 0 if policy_ok else 1

    REPORTS.mkdir(parents=True, exist_ok=True)
    clippy_ok = check_clippy("arm64")
    return 0 if (policy_ok and clippy_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
