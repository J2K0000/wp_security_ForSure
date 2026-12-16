"""Tests for the LLM-friendly Markdown reporter, list --format json/markdown,
diff --format markdown/llm, and agent documentation contracts (AGENTS.md, llms.txt)."""

import json
from pathlib import Path

from wp_security_forsure.__main__ import main, resolve_format
from wp_security_forsure.diff import compare, render_markdown
from wp_security_forsure.scanner.checks.base import CheckResult
from wp_security_forsure.scanner.engine import check_catalog
from wp_security_forsure.scanner.reporters import FORMATS, get_reporter
from wp_security_forsure.scanner.status import STATUS_ERROR, STATUS_OK, STATUS_SKIPPED, set_status


def _sample_results():
    ok_crit = set_status(CheckResult(
        check_name="rest_batch",
        title="REST API batch",
        description="Checks wp2shell",
        severity="CRITICAL",
        passed=False,
        findings=[{
            "message": "WordPress 6.9.4 vulnerable to wp2shell (CVE-2026-63030)",
            "severity": "CRITICAL",
            "confidence": "confirmed",
            "evidence": "Route /batch/v1 exposed; define('DB_PASSWORD', 'SuperSecretValue123!');",
            "url": "https://example.com/wp-json/batch/v1",
            "scoring": {"cvss": 9.8, "cve_ids": ["CVE-2026-63030"], "epss": 0.72},
            "kev": {"cve_id": "CVE-2026-63030"},
        }],
    ), STATUS_OK)

    ok_info = set_status(CheckResult(
        check_name="fingerprint",
        title="Fingerprint",
        description="Inventory",
        severity="INFO",
        passed=True,
        findings=[{
            "message": "Fingerprint: core=6.9.4, 2 plugin(s), 1 theme(s)",
            "severity": "INFO",
            "confidence": "confirmed",
            "evidence": "Plugins: akismet",
            "url": "https://example.com",
        }],
    ), STATUS_OK)

    skipped = set_status(CheckResult(
        check_name="file_exposure",
        title="Exposed files",
        description="Sensitive files",
        severity="HIGH",
        passed=False,
    ), STATUS_SKIPPED)

    err = set_status(CheckResult(
        check_name="ssl_tls",
        title="SSL/TLS",
        description="TLS check",
        severity="HIGH",
        passed=False,
        findings=[{
            "message": "TLS handshake timed out",
            "severity": "INFO",
            "confidence": "confirmed",
        }],
    ), STATUS_ERROR)
    return [ok_crit, ok_info, skipped, err]


def test_formats_include_markdown_aliases():
    for alias in ("markdown", "md", "llm"):
        assert alias in FORMATS
    assert resolve_format(None, "audit.md") == "markdown"
    assert resolve_format(None, "audit.markdown") == "markdown"
    assert resolve_format("llm", "audit.txt") == "llm"


def test_markdown_reporter_en_structure_and_redaction():
    rep = get_reporter("llm", _sample_results(), "https://example.com", {"lang": "en"})
    out = rep.generate()

    # YAML frontmatter
    assert out.startswith("---\n")
    assert 'target: "https://example.com"' in out
    assert "audit_status: incomplete" in out
    assert "exit_code: 1" in out
    assert "critical: 1" in out

    # Key sections
    assert "# WordPress Security Audit: https://example.com" in out
    assert "## Opportunistic bot exposure" in out
    assert "## Actionable Findings" in out
    assert "### CRITICAL" in out
    assert "CVE: CVE-2026-63030" in out
    assert "EPSS: 72.0%" in out
    assert "CISA KEV: actively exploited" in out
    assert "## Incomplete or Skipped Checks" in out
    assert "**[ERROR]** `ssl_tls`" in out
    assert "**[SKIPPED]** `file_exposure`" in out
    assert "## Informational Notes (INFO)" in out

    # Secret redaction enforced
    assert "SuperSecretValue123!" not in out


def test_markdown_reporter_fr_localization():
    rep = get_reporter("markdown", _sample_results(), "https://example.com", {"lang": "fr"})
    out = rep.generate()
    assert "# Audit de sécurité WordPress : https://example.com" in out
    assert "## Exposition aux bots opportunistes" in out
    assert "## Constats actionnables" in out
    assert "## Contrôles non réalisés ou en erreur" in out
    assert "## Vérifications permanentes côté propriétaire" in out


def test_check_catalog_exposes_agent_metadata():
    catalog = check_catalog("en")
    assert len(catalog) >= 30
    by_name = {c["name"]: c for c in catalog}
    assert "access_tier" in by_name["fingerprint"]
    assert "requires_authorized" in by_name["fingerprint"]
    assert "opt_in" in by_name["browser_render"]
    assert by_name["browser_render"]["opt_in"] == "render"
    assert "depends_on" in by_name["vulnerability_scan"]
    assert "fingerprint" in by_name["vulnerability_scan"]["depends_on"]


def test_cli_list_json_and_markdown(capsys):
    rc = main(["list", "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == len(payload["checks"])
    assert payload["count"] >= 30
    assert all("access_tier" in c and "depends_on" in c for c in payload["checks"])

    rc = main(["list", "--format", "llm"])
    assert rc == 0
    md = capsys.readouterr().out
    assert "| Check | Priority | Tier | Opt-in | Title |" in md
    assert "`vulnerability_scan`" in md


def test_diff_markdown_output_and_cli(tmp_path, capsys):
    old = {
        "scan": {"target": "https://example.com", "date": "2026-12-01", "tool": "wp_security_ForSure 0.2.1"},
        "results": [{
            "check_name": "security_headers",
            "title": "Security headers",
            "status": "ok",
            "findings": [{"message": "Missing CSP", "severity": "MEDIUM", "confidence": "confirmed", "url": "https://example.com"}],
        }],
    }
    new = {
        "scan": {"target": "https://example.com", "date": "2026-12-16", "tool": "wp_security_ForSure 0.2.1"},
        "results": [{
            "check_name": "security_headers",
            "title": "Security headers",
            "status": "ok",
            "findings": [
                {"message": "Missing CSP", "severity": "MEDIUM", "confidence": "confirmed", "url": "https://example.com"},
                {"message": "wp2shell exposed", "severity": "CRITICAL", "confidence": "confirmed", "url": "https://example.com/wp-json/batch/v1"},
            ],
        }],
    }
    md = render_markdown(compare(old, new), lang="en")
    assert md.startswith("---\n")
    assert "added: 1" in md
    assert "regression: true" in md
    assert "exit_code: 1" in md
    assert "`security_headers`: wp2shell exposed" in md

    old_p = tmp_path / "old.json"
    new_p = tmp_path / "new.json"
    old_p.write_text(json.dumps(old), encoding="utf-8")
    new_p.write_text(json.dumps(new), encoding="utf-8")
    rc = main(["diff", str(old_p), str(new_p), "--format", "llm"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "critical_regressions: 1" in out


def test_agent_docs_exist_and_no_em_dash():
    root = Path(__file__).resolve().parent.parent
    for fname in ("AGENTS.md", "llms.txt"):
        p = root / fname
        assert p.is_file(), f"Missing {fname}"
        txt = p.read_text(encoding="utf-8")
        assert "--format llm" in txt
        assert "\u2014" not in txt
