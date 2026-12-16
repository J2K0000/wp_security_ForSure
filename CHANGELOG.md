# Changelog

All notable changes to wp_security_ForSure. Dates are UTC.

## 0.2.1, 2026-12-16

LLM-friendly reading and usage for AI coding agents (Codex, Claude Code, Antigravity, Cursor).

### Added

- **LLM-friendly Markdown output (`--format markdown`, aliases `md` and `llm`, `.md` extension).**
  Token-efficient report with YAML frontmatter (target, status, exit code, severity/confidence
  counters), Opportunistic Bot Exposure, actionable findings sorted by severity with
  `[CONFIRMED]`/`[POTENTIAL]` tags, explicit list of skipped and failed checks, compact limits, and
  full secret redaction.
- **Agent discovery contracts.** Added `AGENTS.md` and `llms.txt` at the repository root with
  passive-only guardrails, CLI recipes (`--format llm --quiet`), exit-code handling (`0`/`1`/`2`/`3`),
  and anti-hallucination rules for reading reports.
- **Structured check catalog.** `wp-security-forsure list --format json` (and `--format llm`) now
  outputs each check's `priority`, `access_tier`, `requires_authorized`, `opt_in`, and `depends_on`.
- **LLM Markdown diff.** `wp-security-forsure diff old.json new.json --format llm` (or `.md`).

## 0.2.0, 2026-12-16

The audit stays 100% read-only: `GET`, `HEAD` and `OPTIONS` only, no attack payload, the same SSRF
guard and access levels. `tests/test_passivity.py` is unchanged and passes.

### Added

- **English by default, French on request.** `--lang en|fr` (or `lang:` in the configuration, `en` by
  default) sets the language of the CLI help and messages, statuses, check titles and descriptions,
  report headings and labels (terminal, JSON, HTML, SARIF, `diff`), incident guidance and access
  narratives. Translations live in `wp_security_forsure/i18n.py`; a test fails if a key misses a
  language. Finding messages written by the checks are not translated yet: most are in French.
- **Opportunistic bot exposure.** A block at the top of the HTML and terminal reports, and the
  `opportunistic_exposure` key in JSON, group the findings that mass-scanning bots look for by
  vector: known flaws exploited at scale (CISA KEV, wp2shell, EPSS of at least 10%), leaked
  credentials and sensitive files, account harvesting, compromise already present. It sends no
  request and creates no finding.
- **`diff` command.** `wp-security-forsure diff old.json new.json` lists added, resolved and
  changed findings, without any network request (options `--format terminal|json`, `--output`,
  `--lang en|fr`). Exit code 1 when a confirmed critical finding appears or a finding becomes confirmed
  critical, 0 otherwise, 2 on a usage error or an unreadable report.
- **SARIF 2.1.0 output.** `--format sarif`, or an `--output` file ending in `.sarif`: one rule per
  check performed, one result per finding above INFO (CRITICAL and HIGH as `error`, MEDIUM as
  `warning`, LOW as `note`, plus a `security-severity` score), stable `partialFingerprints`, secrets
  masked like in the other formats. An incomplete audit sets `invocations[0].executionSuccessful` to
  false and lists each check not performed, so an empty SARIF never passes for a clean site.
- **Theme status on wordpress.org.** `plugin_status` now also checks each detected theme through the
  themes API (`themes/info/1.2`, cached 7 days): a closed theme is HIGH, a theme not updated for more
  than 2 years is a potential MEDIUM, and themes absent from the directory are listed in one INFO
  finding (the API answers "Theme not found" both for a removed theme and for a premium, custom or
  child theme, so the tool does not conclude).
- **Multi-page inventory.** `fingerprint` reads, besides the home page, the internal pages that
  `visit_profiles` already fetched: a plugin or theme loaded only on an inner page is inventoried
  and sent to `vulnerability_scan`, with no extra request. Without `visit_profiles`, nothing changes.
- **Progress.** `ScanEngine.run_all(on_progress=...)` calls back before and after each check (index,
  total, name, requests used, time elapsed, status). The CLI prints it on stderr, so stdout stays a
  clean report; `--quiet` (`-q`) hides it.
- **Docker image.** A `Dockerfile` (Python slim, the `[render]` extra and Playwright's Chromium, an
  unprivileged user, `ENTRYPOINT ["wp-security-forsure"]`) and a `.dockerignore` that keeps tests,
  docs, secrets and local caches out of the build context.

### Changed

- **JSON report, language-independent values (breaking).** `summary.audit_status` is now `complete`
  or `incomplete` (was `complet` or `incomplet`), and `incident_response.placement` is `top` or
  `annex` (was `en_tete` or `annexe`). Scripts that read these values must be updated.
- JSON report: `scan.lang` gives the report language; `data_sources.cve.consulted` says whether the
  CVE source was queried.
- `high_risk_plugins` writes its findings in the report language.
- The HTML report shows the real tool version (it was fixed at v0.1.0).

### Fixed

- `ssl_tls`: a certificate without an OCSP URL (Let's Encrypt since May 2025) has nothing to staple;
  missing stapling is no longer reported as a defect.

## 0.1.0, 2026-11-27

First public release of a passive, read-only external security audit for WordPress sites. It is
meant for site owners and the people they mandate. It is not an attack tool: it only reads, and the
rules it follows are in [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md).

### What it does

- 32 checks, listed by `wp-security-forsure list`. They cover the inventory of components and their
  known vulnerabilities (wpvulnerability, CISA KEV, EPSS), exposed files, the REST API, login
  protection, transport security, email authentication, injections and SEO spam. An optional
  sandboxed Chromium pass (`--render`) runs the pages' JavaScript.
- Graduated access: by default, the home page and standard public endpoints only. Guessed unlinked
  paths need `--authorized`, for audits under the owner's written permission.
- Every report states its limits and ends with checks for the owner and an incident procedure.
- A coverage map of 50 WordPress and PHP vulnerability classes says what the tool tests and what it
  cannot see ([docs/COVERAGE.md](docs/COVERAGE.md)).

### Lessons from the first real audit (shared hosting)

At full speed, the `--authorized` pass got the auditor's address banned by the hosting provider about
a minute and a half after guessed paths started (258 requests). The tool then sent 346 more requests,
345 of them refused or cut, while reporting a complete audit. The ban started right after probes
for `wp-config.php` backups: a host may react to volume or to such probes, and spacing requests only
addresses volume. Fixed before this release:

- requests to the audited site are spaced (1 s, 2 s for guessed paths, `--delay`);
- the audit stops at the first sign of blocking (HTTP 429, a hosting ban page, a Cloudflare
  challenge, or a home page that turns to 403 after a run of refusals) and reports itself incomplete
  (exit code 3);
- a dropped connection is retried once, then the check says its result is partial;
- `readme.html` no longer unlocks `wp-admin/install.php` without `--authorized`;
- false positives removed: open registration on a closed site, WordPress's native REST CORS reported
  as critical, the core test cookie taken for a session cookie, core REST namespaces counted as
  plugins, a namespace mapped to the wrong plugin slug, TLS 1.0, 1.1 and 1.3 misread from a refused
  handshake, ordinary hidden markup and review widgets reported as SEO spam.
