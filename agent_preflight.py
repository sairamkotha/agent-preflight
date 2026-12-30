#!/usr/bin/env python3
"""
agent-preflight: Zero-dependency runtime guardrail checker for AI coding agents.

Enforces 5 deterministic invariants instead of relying on prompt promises:
  1. API contract: gate structured JSON parsing on stop_reason (not HTTP 200 alone)
  2. DB timeout: catch overridable SET/RESET statement_timeout patterns
  3. Exit codes: catch piped test commands without `set -o pipefail`
  4. Loop control: hash repeated errors and enforce hard wall-time caps
  5. Audit mode: scan a repo for common agent-harness blind spots

Exit codes:
  0 = pass (no violations)
  2 = guardrail violation(s) found
  1 = invocation / IO error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional

SAFE_STOP_REASONS = {"end_turn", "tool_use"}

PIPE_TEST_RE = re.compile(
    r"\b(?:pytest|jest|vitest|gradle|gradlew|cargo\s+test|go\s+test|npm\s+test|pnpm\s+test|yarn\s+test|xcodebuild)\b"
    r"[^\n]*\|\s*(?:tee|head|tail|grep|awk|sed)\b",
    re.IGNORECASE,
)
PIPEFAIL_RE = re.compile(r"set\s+-[a-z]*o\s+pipefail|set\s+-[a-z]*[eE]o\s+pipefail", re.IGNORECASE)

SQL_OVERRIDE_RE = re.compile(
    r"\bSET\s+(?:LOCAL\s+|SESSION\s+)?statement_timeout\s*(?:=|TO)\s*['\"]?(\w+)['\"]?",
    re.IGNORECASE,
)
ALTER_ROLE_TIMEOUT_RE = re.compile(
    r"\bALTER\s+(?:ROLE|USER)\s+\S+\s+SET\s+statement_timeout\b",
    re.IGNORECASE,
)
STOP_REASON_SKIP_RE = re.compile(
    r"\.(?:parse|loads?)\s*\(",
    re.IGNORECASE,
)
CLAUDE_CALL_RE = re.compile(
    r"\b(?:messages\.create|anthropic|claude)\b",
    re.IGNORECASE,
)

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
SHELL_EXTS = {".sh", ".bash", ".zsh"}
SQL_EXTS = {".sql"}
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".tsx", ".jsx"}


@dataclass
class Finding:
    rule: str
    severity: str
    location: str
    message: str


def check_response_payload(raw: str, location: str = "<stdin>") -> List[Finding]:
    """Fail if an LLM API JSON response lacks a safe stop_reason."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [Finding("API_JSON_INVALID", "error", location, f"Invalid JSON payload: {exc}")]

    if not isinstance(data, dict):
        return [Finding("API_STOP_REASON_MISSING", "error", location, "Expected JSON object with stop_reason.")]

    stop = data.get("stop_reason")
    if stop is None:
        return [Finding("API_STOP_REASON_MISSING", "error", location, "Missing stop_reason; do not trust HTTP 200 alone.")]
    if stop not in SAFE_STOP_REASONS:
        return [
            Finding(
                "API_UNSAFE_STOP_REASON",
                "error",
                location,
                f"Unsafe stop_reason={stop!r}; discard payload instead of parsing as valid structured output.",
            )
        ]
    return []


def check_shell_text(text: str, location: str = "<shell>") -> List[Finding]:
    """Catch test runners piped through tee/head/tail/grep without pipefail."""
    findings: List[Finding] = []
    has_pipefail = bool(PIPEFAIL_RE.search(text))
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if PIPE_TEST_RE.search(stripped) and not has_pipefail:
            findings.append(
                Finding(
                    "PIPE_MASKS_EXIT_CODE",
                    "error",
                    f"{location}:{lineno}",
                    "Test command is piped without `set -o pipefail`; pipe exit code can turn failures green.",
                )
            )
    return findings


def check_sql_text(text: str, location: str = "<sql>") -> List[Finding]:
    """Flag USERSET statement_timeout illusions and direct overrides."""
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        m = SQL_OVERRIDE_RE.search(stripped)
        if m:
            val = m.group(1)
            findings.append(
                Finding(
                    "SQL_TIMEOUT_OVERRIDE",
                    "error",
                    f"{location}:{lineno}",
                    f"Session overrides statement_timeout={val!r}. Block raw SET via RPC/proxy or enforce an out-of-band cancel watchdog.",
                )
            )
        if ALTER_ROLE_TIMEOUT_RE.search(stripped):
            findings.append(
                Finding(
                    "SQL_ROLE_TIMEOUT_NOT_LOCKED",
                    "warn",
                    f"{location}:{lineno}",
                    "ALTER ROLE ... SET statement_timeout is USERSET in vanilla Postgres; it sets a default, not a hard lock.",
                )
            )
    return findings


def check_code_text(text: str, location: str = "<code>") -> List[Finding]:
    """Heuristic check for LLM JSON parsing without stop_reason gating."""
    if CLAUDE_CALL_RE.search(text) and STOP_REASON_SKIP_RE.search(text) and "stop_reason" not in text:
        return [
            Finding(
                "API_STOP_REASON_UNCHECKED",
                "warn",
                location,
                "File appears to call Claude and parse JSON without checking `stop_reason` (e.g., `schema_enforcement_failed`).",
            )
        ]
    return []


def audit_directory(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        ext = path.suffix.lower()
        if ext not in (SHELL_EXTS | SQL_EXTS | CODE_EXTS):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        if ext in SHELL_EXTS:
            findings.extend(check_shell_text(text, rel))
        elif ext in SQL_EXTS:
            findings.extend(check_sql_text(text, rel))
        elif ext in CODE_EXTS:
            findings.extend(check_code_text(text, rel))
    return findings


def run_guarded(cmd: str, max_seconds: int, state_file: Optional[Path]) -> tuple[int, List[Finding]]:
    """Run command with hard wall-time cap, raw exit code, and 2x identical error-hash halt."""
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=max_seconds)
    except subprocess.TimeoutExpired:
        return 2, [Finding("RUN_TIMEOUT_EXCEEDED", "error", cmd, f"Hard cap exceeded ({max_seconds}s); terminated.")]

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)

    if proc.returncode == 0:
        if state_file and state_file.exists():
            state_file.unlink()
        return 0, []

    err_sig = hashlib.sha256((proc.stderr.strip() or f"exit:{proc.returncode}").encode("utf-8")).hexdigest()[:16]
    findings = [Finding("RUN_FAILED", "error", cmd, f"Raw exit code {proc.returncode} (err_hash={err_sig}).")]

    if state_file:
        prev = state_file.read_text(encoding="utf-8").strip() if state_file.exists() else ""
        state_file.write_text(err_sig, encoding="utf-8")
        if prev == err_sig:
            findings.append(
                Finding(
                    "REPEATED_ERROR_HASH_HALT",
                    "error",
                    cmd,
                    f"Identical error hash ({err_sig}) repeated twice — halt loop and escalate to a human.",
                )
            )
    return 2, findings


def emit(findings: List[Finding], as_json: bool) -> int:
    errors = [f for f in findings if f.severity == "error"]
    if as_json:
        print(json.dumps({"ok": len(errors) == 0, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        if not findings:
            print("PASS: 0 guardrail violations found.")
        else:
            for f in findings:
                tag = "FAIL" if f.severity == "error" else "WARN"
                print(f"[{tag}] {f.rule} ({f.location}): {f.message}")
    return 2 if errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic runtime guardrail checker for AI coding agents.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_resp = sub.add_parser("check-response", help="Validate an LLM JSON response file (or stdin '-') for safe stop_reason.")
    p_resp.add_argument("file", help="Path to JSON file or '-' for stdin")

    p_sh = sub.add_parser("check-shell", help="Check a shell script for piped tests without pipefail.")
    p_sh.add_argument("file", help="Path to shell script")

    p_sql = sub.add_parser("check-sql", help="Check SQL for statement_timeout overrides / USERSET defaults.")
    p_sql.add_argument("file", help="Path to SQL file")

    p_audit = sub.add_parser("audit", help="Scan a directory for common agent-harness blind spots.")
    p_audit.add_argument("path", nargs="?", default=".", help="Directory to scan")

    p_run = sub.add_parser("run", help="Run a command with hard timeout, raw exit code, and 2x error-hash halt.")
    p_run.add_argument("--max-seconds", type=int, default=60)
    p_run.add_argument("--state-file", type=Path, default=Path(".agent_preflight_last_err"))
    p_run.add_argument("cmd", help="Shell command string to execute")

    args = parser.parse_args()

    if args.command == "check-response":
        raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        return emit(check_response_payload(raw, args.file), args.json)
    if args.command == "check-shell":
        text = Path(args.file).read_text(encoding="utf-8")
        return emit(check_shell_text(text, args.file), args.json)
    if args.command == "check-sql":
        text = Path(args.file).read_text(encoding="utf-8")
        return emit(check_sql_text(text, args.file), args.json)
    if args.command == "audit":
        return emit(audit_directory(Path(args.path)), args.json)
    if args.command == "run":
        code, findings = run_guarded(args.cmd, args.max_seconds, args.state_file)
        if code == 0 and not findings:
            return emit([], args.json)
        emit(findings, args.json)
        return code
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
