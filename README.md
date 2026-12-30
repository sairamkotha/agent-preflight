# `agent-preflight`

Zero-dependency Python runtime guardrail checker for AI coding agents. Enforces 5 checks in code instead of hoping system prompts behave:

1. **API contract (`check-response`):** Rejects HTTP 200 LLM responses unless `stop_reason` is `end_turn` or `tool_use` (catches `schema_enforcement_failed`).
2. **DB timeout (`check-sql`):** Flags `SET statement_timeout` overrides and warns that `ALTER ROLE ... SET statement_timeout` is `USERSET` in vanilla PostgreSQL.
3. **Silent green CI (`check-shell`):** Flags test runners piped through `tee`/`head`/`tail`/`grep` without `set -o pipefail`.
4. **Loop & timeout cap (`run`):** Enforces a hard wall-time cap, surfaces the raw exit code, and halts when the exact same stderr hash repeats twice.
5. **Repo scan (`audit`):** Walks shell, SQL, and JS/TS/Python files to spot common agent-harness blind spots (exit `0` clean, `2` violations).

## Quick Start

```bash
# Scan a repository
python3 agent_preflight.py audit .

# Validate a Claude / LLM JSON response
echo '{"stop_reason":"schema_enforcement_failed"}' | python3 agent_preflight.py check-response -

# Check a CI script for pipe-masked test failures
python3 agent_preflight.py check-shell scripts/test.sh

# Check SQL migrations / agent tool SQL
python3 agent_preflight.py check-sql migrations/agent_role.sql

# Run a command with hard timeout + 2x repeated error-hash halt
python3 agent_preflight.py run --max-seconds 60 "pytest tests/"
```

Pass `--json` before the subcommand for machine-readable CI/agent output.

## Tests

```bash
python3 -m unittest discover -v
```

## Notes
- Vanilla PostgreSQL note: `ALTER ROLE ... SET statement_timeout` only sets a default; prevent raw `SET`/`RESET` via parameterized RPCs, a proxy/parser extension, or an out-of-band `pg_stat_activity` cancel watchdog.
- Structured Outputs note: Cloud routing differs (e.g., Amazon Bedrock surfaces schema mismatches as HTTP 400 errors rather than HTTP 200 `stop_reason`).

## Author
Built by **Sai Ram Kotha** — Mobile & On-Device AI Architect.
- Notes & teardowns on X: https://x.com/sairamkotha
- Deep-dives on Hashnode: https://sairamkotha.hashnode.dev

## License
MIT
