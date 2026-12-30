import tempfile
import unittest
from pathlib import Path

from agent_preflight import (
    audit_directory,
    check_code_text,
    check_response_payload,
    check_shell_text,
    check_sql_text,
    run_guarded,
)


class AgentPreflightTests(unittest.TestCase):
    def test_response_blocks_schema_enforcement_failed(self):
        findings = check_response_payload('{"stop_reason": "schema_enforcement_failed", "content": []}')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "API_UNSAFE_STOP_REASON")

    def test_response_allows_end_turn(self):
        self.assertEqual(check_response_payload('{"stop_reason": "end_turn", "content": []}'), [])

    def test_shell_catches_piped_test_without_pipefail(self):
        findings = check_shell_text("#!/usr/bin/env bash\npytest tests/ | tee run.log\n")
        self.assertEqual([f.rule for f in findings], ["PIPE_MASKS_EXIT_CODE"])

    def test_shell_allows_piped_test_with_pipefail(self):
        self.assertEqual(check_shell_text("set -euo pipefail\npytest tests/ | tee run.log\n"), [])

    def test_sql_catches_override_and_warns_role_default(self):
        sql = "ALTER ROLE agent_ro SET statement_timeout = '15s';\nSET statement_timeout = 0;\n"
        rules = [f.rule for f in check_sql_text(sql)]
        self.assertIn("SQL_ROLE_TIMEOUT_NOT_LOCKED", rules)
        self.assertIn("SQL_TIMEOUT_OVERRIDE", rules)

    def test_code_heuristic_warns_without_stop_reason(self):
        code = "res = client.messages.create(model='claude-sonnet-5-6')\ndata = json.loads(res.content)"
        self.assertEqual([f.rule for f in check_code_text(code)], ["API_STOP_REASON_UNCHECKED"])

    def test_run_guarded_halts_on_repeated_error_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "last_err"
            code1, f1 = run_guarded("python3 -c 'import sys; sys.stderr.write(\"boom\"); sys.exit(1)'", 5, state)
            code2, f2 = run_guarded("python3 -c 'import sys; sys.stderr.write(\"boom\"); sys.exit(1)'", 5, state)
            self.assertEqual(code1, 2)
            self.assertEqual(code2, 2)
            self.assertNotIn("REPEATED_ERROR_HASH_HALT", [f.rule for f in f1])
            self.assertIn("REPEATED_ERROR_HASH_HALT", [f.rule for f in f2])

    def test_run_guarded_enforces_timeout(self):
        code, findings = run_guarded("python3 -c 'import time; time.sleep(3)'", 1, None)
        self.assertEqual(code, 2)
        self.assertEqual([f.rule for f in findings], ["RUN_TIMEOUT_EXCEEDED"])

    def test_audit_directory_scans_mixed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ci.sh").write_text("npm test | tee out.log\n", encoding="utf-8")
            (root / "db.sql").write_text("SET statement_timeout = '60s';\n", encoding="utf-8")
            rules = {f.rule for f in audit_directory(root)}
            self.assertEqual(rules, {"PIPE_MASKS_EXIT_CODE", "SQL_TIMEOUT_OVERRIDE"})


if __name__ == "__main__":
    unittest.main()
