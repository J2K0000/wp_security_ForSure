# AGENTS.md: Operating Guide for AI Coding Agents

This file tells AI agents (Codex, Claude Code, Antigravity, Cursor, Gemini CLI) how to run, read, and contribute to **wp_security_ForSure** safely and accurately.

## 1. What This Tool Is (and Is Not)

- **Passive, read-only external security audit for WordPress**: maps what opportunistic mass-scanning bots can observe on a WordPress site (known CVEs, CISA KEV / high-EPSS flaws, leaked secrets and backups, exposed login / XML-RPC / user enumeration, abandoned plugins and themes, client-side injections).
- **Strict invariant**: `GET`, `HEAD`, and `OPTIONS` only. No form submission, no brute force, no uploads, no injection payloads, no exploitation. Never propose or add active attack flags.
- **Authorization rule**: Only run against sites the user owns or has written permission to audit. Never pass `--authorized` unless the user explicitly confirms written authorization for unlinked path probing.
- **`--render` safety**: `--render` executes the target site's JavaScript inside sandboxed Chromium. Only recommend or run it inside a disposable VM or the provided `Dockerfile` container, never on a developer workstation with live credentials.

## 2. Recommended CLI Usage for LLM Agents

Always pass `--quiet` (`-q`) when capturing stdout so progress output on stderr does not clutter tool logs, and prefer `--format llm` (alias of `--format markdown` / `md`) for compact, token-efficient reading.

```bash
# 1. Inspect available checks programmatically (priority, access_tier, opt_in, depends_on)
wp-security-forsure list --format json

# 2. Run a passive audit and get an LLM-optimized Markdown report on stdout
wp-security-forsure audit https://example.com --format llm --quiet

# 3. Run targeted checks only (fast)
wp-security-forsure audit https://example.com --checks fingerprint,vulnerability_scan,plugin_status,rest_batch --format llm --quiet

# 4. Save both structured JSON (for future diff) and LLM Markdown
wp-security-forsure audit https://example.com --format json --output audit.json --quiet
wp-security-forsure audit https://example.com --format llm --output audit.md --quiet

# 5. Compare two JSON audits in LLM-friendly Markdown
wp-security-forsure diff old.json new.json --format llm

# 6. Optional threat-intel snapshots (explicit opt-in, network)
wp-security-forsure refresh-kev
wp-security-forsure refresh-epss

# 7. French output if requested by the user
wp-security-forsure audit https://example.com --format llm --lang fr --quiet
```

Shared hosting rate limits: if the target runs on shared hosting or returns 403/429, increase `--delay` (e.g. `--delay 3`) before retrying.

## 3. Exit Codes (Handle Every Code Explicitly)

| Exit code | Meaning | What the agent MUST do |
|---|---|---|
| `0` | Audit complete, no confirmed `CRITICAL` finding | Summarize findings by severity; still report `audit_limits` and any skipped checks (`--authorized` / `--render`). |
| `1` | At least one confirmed `CRITICAL` finding (or critical regression in `diff`) | Escalate immediately. Highlight `Opportunistic Bot Exposure` and `Incident Response` if compromise indicators exist. |
| `2` | Usage error (bad flag, unknown check, unreadable file) | Fix the command invocation; do not report as a security result. |
| `3` | Incomplete audit (target unreachable, blocked by WAF/host, or check error) | **NEVER report the site as clean.** State explicitly that the audit is incomplete and list the failed/blocked checks. |

## 4. Anti-Hallucination Rules When Interpreting Reports

1. **`confirmed` vs `potential`**: Never present a `potential` finding as a proven vulnerability. Tell the user it requires manual verification.
2. **Skipped checks are not clean checks**: Without `--authorized`, level-2 checks (`file_exposure`, `database_exposure`, guessed `readme.txt`, etc.) are skipped. Always mention what was not tested.
3. **Respect `audit_limits`**: External black-box audits cannot see server-side backdoors (`functions.php`, `mu-plugins`, drop-ins), 2FA status per admin, `DISALLOW_FILE_EDIT`, file permissions, or backups. Always remind the user when asked "is my site hacked?".
4. **Secrets are redacted**: Any secret found is redacted before output. Never try to re-fetch raw exposed files to reveal passwords.

## 5. Rules for Contributing Code to This Repository

- **Passivity gate**: `python -m pytest -q` (including `tests/test_passivity.py` and `tests/test_coverage_doc.py`) must pass 100%.
- **No active probes**: Contributions adding `POST`/`PUT`/`DELETE`, auth attempts, or attack payloads are rejected.
- **No em-dash (U+2014)**: Enforced by tests. Use `:`, `,`, parentheses, or separate sentences.
- **i18n**: Default language is English (`en`), with French (`fr`) supported via `wp_security_forsure/i18n.py`. Every new key in `i18n.py` must define both `en` and `fr`.
- **Redaction**: All reporters must pass output through `redact_obj` / `redact_text`.
