"""Markdown / LLM Reporter: compact, token-efficient report for AI agents and humans.

Designed for coding agents (Codex, Claude Code, Antigravity, Cursor, etc.) and
quick human reading:
  - YAML frontmatter with machine-readable summary counters and exit code;
  - zero ANSI codes, zero HTML/CSS boilerplate;
  - Opportunistic Bot Exposure surfaced first;
  - actionable findings sorted by severity with [CONFIRMED] / [POTENTIAL] tags;
  - explicit list of skipped and failed checks so an agent never mistakes an
    incomplete audit for a clean site;
  - full secret redaction (redact_obj + redact_text) so secrets never leak into
    an LLM context window.
"""

from datetime import datetime, timezone
from typing import List

from wp_security_forsure import TOOL_NAME, __version__
from . import BaseReporter
from .guidance import audit_limits_block, incident_block, recommendations_block
from .impact import narrative, opportunistic_exposure
from ..access_tiers import access_level
from ..checks.base import SEVERITY_ORDER
from ..redact import redact_text
from ..status import (STATUS_ERROR, STATUS_SKIPPED, audit_is_complete,
                      error_results, get_status, incomplete_label, ok_results,
                      skip_label, skipped_results)
from ...i18n import t

_ACTIONABLE_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_MAX_EVIDENCE_CHARS = 400


def _clean_inline(text: str, max_len: int = _MAX_EVIDENCE_CHARS) -> str:
    """Collapse whitespace/newlines to a compact single-line string."""
    parts = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    joined = " | ".join(parts)
    if len(joined) > max_len:
        return joined[: max_len - 3].rstrip() + "..."
    return joined


def _exit_code(results) -> int:
    has_crit = any(
        f.get("severity") == "CRITICAL" and f.get("confidence", "confirmed") == "confirmed"
        for r in ok_results(results)
        for f in (r.findings or [])
    )
    if has_crit:
        return 1
    if not audit_is_complete(results):
        return 3
    return 0


def _yaml_scalar(value: str) -> str:
    """Quote a scalar safely for YAML frontmatter."""
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


class MarkdownReporter(BaseReporter):
    """Compact Markdown report optimized for LLM consumption (--format markdown|md|llm)."""

    def generate(self) -> str:
        lang = self.lang
        done = ok_results(self.results)
        errors = error_results(self.results)
        skipped = skipped_results(self.results)
        complete = audit_is_complete(self.results)
        level = access_level(self.config)
        code = _exit_code(self.results)

        by_sev = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        confirmed_count = 0
        potential_count = 0
        for r in done:
            for f in r.findings or []:
                sev = str(f.get("severity", "INFO")).upper()
                by_sev[sev] = by_sev.get(sev, 0) + 1
                if f.get("confidence", "confirmed") == "confirmed":
                    confirmed_count += 1
                else:
                    potential_count += 1

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines: List[str] = [
            "---",
            f"tool: {_yaml_scalar(f'{TOOL_NAME} {__version__}')}",
            f"target: {_yaml_scalar(self.target)}",
            f"date: {_yaml_scalar(now_iso)}",
            f"lang: {_yaml_scalar(lang)}",
            f"access_level: {level}",
            f"audit_status: {'complete' if complete else 'incomplete'}",
            f"exit_code: {code}",
            f"checks: {{total: {len(self.results)}, ok: {len(done)}, skipped: {len(skipped)}, error: {len(errors)}}}",
            f"findings: {{confirmed: {confirmed_count}, potential: {potential_count}, "
            f"critical: {by_sev['CRITICAL']}, high: {by_sev['HIGH']}, "
            f"medium: {by_sev['MEDIUM']}, low: {by_sev['LOW']}, info: {by_sev['INFO']}}}",
            "---",
            "",
        ]

        if lang == "fr":
            lines.append(f"# Audit de sécurité WordPress : {self.target}")
            status_text = "Audit complet" if complete else incomplete_label(self.results, lang)
            lines.append(f"**Statut** : {status_text} (code de sortie `{code}`) · **Niveau d'accès** : {level}")
        else:
            lines.append(f"# WordPress Security Audit: {self.target}")
            status_text = "Complete audit" if complete else incomplete_label(self.results, lang)
            lines.append(f"**Status**: {status_text} (exit code `{code}`) · **Access level**: {level}")
        lines.append("")

        # 1. Incident response at the top if compromise indicator detected
        incident = incident_block(self.results, lang)
        if incident["highlighted"]:
            lines.extend(self._render_incident(incident, lang))

        # 2. Opportunistic Bot Exposure
        opp = opportunistic_exposure(done, lang)
        if opp.get("exposed"):
            lines.append(f"## {opp['title']}")
            lines.append("")
            for vec in opp["vectors"]:
                lines.append(f"### {vec['label']}")
                for sig in vec["signals"]:
                    conf = "CONFIRMED" if sig.get("confidence", "confirmed") == "confirmed" else "POTENTIAL"
                    sev = sig.get("severity", "INFO")
                    reason = f" ({sig['reason']})" if sig.get("reason") else ""
                    lines.append(f"- **[{sev} / {conf}]** `{sig['check']}`{reason}: {sig.get('message', '')}")
                lines.append("")

        # 3. Actionable Findings (CRITICAL -> LOW)
        actionable = []
        info_notes = []
        for r in done:
            for f in r.findings or []:
                sev = str(f.get("severity", "INFO")).upper()
                if sev in _ACTIONABLE_SEVERITIES:
                    actionable.append((SEVERITY_ORDER.get(sev, 99), r.check_name, f))
                else:
                    info_notes.append((r.check_name, f))
        actionable.sort(key=lambda item: item[0])

        lines.append("## " + ("Constats actionnables" if lang == "fr" else "Actionable Findings"))
        lines.append("")
        if not actionable:
            if complete:
                lines.append(
                    "Aucun constat CRITICAL, HIGH, MEDIUM ou LOW sur les contrôles réalisés."
                    if lang == "fr"
                    else "No CRITICAL, HIGH, MEDIUM, or LOW findings on completed checks."
                )
            else:
                lines.append(
                    "Aucun constat actionnable sur les contrôles réalisés, mais l'audit est incomplet (voir ci-dessous)."
                    if lang == "fr"
                    else "No actionable findings on completed checks, but the audit is incomplete (see below)."
                )
            lines.append("")
        else:
            current_sev = None
            for _, check_name, f in actionable:
                sev = str(f.get("severity", "INFO")).upper()
                if sev != current_sev:
                    current_sev = sev
                    lines.append(f"### {sev}")
                conf = "CONFIRMED" if f.get("confidence", "confirmed") == "confirmed" else "POTENTIAL"
                lines.append(f"- **[{conf}]** `{check_name}`: {f.get('message', '')}")
                if f.get("url"):
                    lines.append(f"  - URL: {f['url']}")
                scoring = f.get("scoring") or {}
                score_bits = []
                if scoring.get("cve_ids"):
                    score_bits.append("CVE: " + ", ".join(scoring["cve_ids"]))
                if scoring.get("cvss") is not None:
                    score_bits.append(f"CVSS: {scoring['cvss']}")
                if scoring.get("epss") is not None:
                    score_bits.append(f"EPSS: {scoring['epss'] * 100:.1f}%")
                if f.get("kev") or scoring.get("kev"):
                    score_bits.append("CISA KEV: actively exploited")
                if score_bits:
                    lines.append("  - " + " · ".join(score_bits))
                imp = narrative(check_name, f.get("message", ""), f, lang=lang)
                if imp.get("enables"):
                    lines.append(f"  - Impact: {imp['enables']}")
                ev = _clean_inline(f.get("evidence", ""))
                if ev:
                    lines.append(f"  - Evidence: {ev}")
            lines.append("")

        # 4. Incomplete / Skipped checks (prevents LLM false reassurance)
        if errors or skipped:
            lines.append("## " + ("Contrôles non réalisés ou en erreur" if lang == "fr"
                                  else "Incomplete or Skipped Checks"))
            lines.append("")
            for r in errors:
                detail = next((f.get("message", "") for f in r.findings or [] if f.get("message")), "")
                lines.append(f"- **[ERROR]** `{r.check_name}`: {detail or t('status.error', lang)}")
            for r in skipped:
                lines.append(f"- **[SKIPPED]** `{r.check_name}`: {skip_label(r, lang)}")
            lines.append("")

        # 5. Informational Notes (compact)
        if info_notes:
            lines.append("## " + ("Notes d'information (INFO)" if lang == "fr"
                                  else "Informational Notes (INFO)"))
            lines.append("")
            for check_name, f in info_notes:
                lines.append(f"- `{check_name}`: {f.get('message', '')}")
            lines.append("")

        # 6. Audit limits & permanent recommendations
        limits = audit_limits_block(lang)
        lines.append(f"## {limits['title']}")
        lines.append("")
        for item in limits["items"]:
            lines.append(f"- {item}")
        lines.append("")

        recs = recommendations_block(lang)
        lines.append("## " + ("Vérifications permanentes côté propriétaire" if lang == "fr"
                              else "Permanent Owner Checks"))
        lines.append("")
        for rec in recs:
            lines.append(f"- **{rec['title']}**: {rec['text']}")
        lines.append("")

        if not incident["highlighted"]:
            lines.extend(self._render_incident(incident, lang))

        return redact_text("\n".join(lines).rstrip() + "\n")

    @staticmethod
    def _render_incident(incident: dict, lang: str) -> List[str]:
        out = [f"## {incident['title']}", "", incident["lead"], ""]
        if incident.get("indicators"):
            for ind in incident["indicators"]:
                out.append(f"- **[{ind['severity']}]** `{ind['check']}`: {ind['message']}")
            out.append("")
        for idx, step in enumerate(incident["steps"], 1):
            out.append(f"{idx}. {step}")
        out.append("")
        if incident.get("warning"):
            out.append(f"> {incident['warning']}")
            out.append("")
        return out
