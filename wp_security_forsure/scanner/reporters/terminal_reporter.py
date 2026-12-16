"""Terminal Reporter : sortie colorée dans le terminal."""

from typing import Optional, TextIO
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.panel import Panel
from rich import box

from . import BaseReporter
from ..checks.base import SEVERITIES
from ..access_tiers import access_level, authorized_warning
from ..status import (audit_is_complete, error_label, error_results, is_error,
                      incomplete_label, is_skipped, ok_results, skip_label,
                      skipped_results)
from ..vulndb import freshness
from ...i18n import t
from .guidance import (audit_limits_block, incident_block, recommendations_block,
                       text as guidance_text)
from .impact import exposure_surface, narrative, opportunistic_exposure

SEVERITY_COLORS = {
    "CRITICAL": "red",
    "HIGH": "orange1",
    "MEDIUM": "yellow",
    "LOW": "blue",
    "INFO": "white",
}

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "INFO": "ℹ️",
    "PASSED": "✅",
    "ERROR": "❌",
}


def _e(value) -> str:
    """Texte issu de la cible : échappé pour ne jamais être lu comme balisage Rich."""
    return escape(str(value or ""))


def _incident_lines(block: dict, lang: str) -> list:
    """Corps du bloc de réponse à incident (texte Rich échappé)."""
    lines = [f"[bold]{_e(block['lead'])}[/]"]
    for ind in block["indicators"][:8]:
        lines.append(f"  [dim]{_e(t('term.indicator', lang))}[/] {_e(ind['message'])} "
                     f"[dim]({_e(ind['check'])}, {_e(ind['severity'])})[/]")
    lines += [f"  {i}. {_e(step)}" for i, step in enumerate(block["steps"], 1)]
    lines.append(f"[bold]{_e(block['warning'])}[/]")
    return lines


def _opportunistic_lines(block: dict, lang: str) -> list:
    """Corps du bloc « exposition aux bots opportunistes » (texte Rich échappé)."""
    lines = [f"[bold]{_e(block['lead'])}[/]"]
    for vector in block["vectors"]:
        lines.append(f"\n[bold]{_e(vector['label'])}[/] "
                     f"[dim]({len(vector['signals'])})[/]")
        lines.append(f"  [dim]{_e(vector['description'])}[/]")
        for sig in vector["signals"][:6]:
            tag = ("" if sig["confidence"] == "confirmed"
                   else f"[dim]({_e(t('report.to_verify', lang))})[/] ")
            color = SEVERITY_COLORS.get(sig["severity"], "white")
            lines.append(f"  [{color}]{SEVERITY_ICONS.get(sig['severity'], '•')}[/] "
                         f"{tag}{_e(sig['message'])} [dim]({_e(sig['check'])})[/]")
        if len(vector["signals"]) > 6:
            lines.append(f"  [dim]+{len(vector['signals']) - 6}[/]")
    return lines


def _print_guidance_annex(console: Console, incident: dict, lang: str) -> None:
    """Annexes communes (reporters/guidance.py) : recommandation 2FA, réponse
    à incident si elle n'est pas en tête, limites de l'audit."""
    title = guidance_text("recommendations_title", lang)
    for rec in recommendations_block(lang):
        console.print(f"\n[bold]{_e(title)} : {_e(rec['title'])}[/]"
                      if lang == "fr" else
                      f"\n[bold]{_e(title)}: {_e(rec['title'])}[/]")
        console.print(f"  {_e(rec['text'])}")
    if not incident["highlighted"]:
        console.print(f"\n[bold]{_e(incident['title'])}[/]")
        for line in _incident_lines(incident, lang):
            console.print(f"  {line}")
    limits = audit_limits_block(lang)
    console.print(f"\n[bold]{_e(limits['title'])}[/]")
    console.print(f"  [dim]{_e(limits['lead'])}[/]")
    for item in limits["items"]:
        console.print(f"  - {_e(item)}")


class TerminalReporter(BaseReporter):
    """Rapport formaté pour le terminal avec Rich."""

    def generate(self, stream: Optional[TextIO] = None) -> str:
        """Affiche le rapport (sur `stream`, sinon la sortie standard) et
        renvoie son texte brut, pour l'écrire dans un fichier (--output)."""
        lang = self.lang
        console = Console(file=stream, record=True)
        done = ok_results(self.results)
        errors = error_results(self.results)
        skipped = skipped_results(self.results)
        level = access_level(self.config)

        console.print()
        if level["authorized"]:
            console.print(Panel(f"[bold]{_e(authorized_warning(lang))}[/]",
                                title=t("term.warning", lang), border_style="red"))
        console.print(Panel(
            f"[bold white]{_e(t('term.header', lang))}[/]\n"
            f"[dim]{_e(t('term.target', lang))}[/] {_e(self.target)}\n"
            f"[dim]{_e(t('term.checks_run', lang))}[/] {len(self.results) - len(skipped)}\n"
            f"[dim]{_e(t('term.access_level', lang))}[/] {_e(level['label'])}",
            title=f"📋 {t('term.report_title', lang)}",
            border_style="cyan",
        ))

        # Résumé exécutif (les contrôles en erreur ne comptent ni comme OK
        # ni comme vulnérabilités)
        passed = sum(1 for r in done if r.passed and not r.findings)
        warnings = sum(1 for r in done if not r.passed and r.findings)
        criticals = sum(1 for r in done
                        if not r.passed and r.max_severity == "CRITICAL")
        highs = sum(1 for r in done
                    if not r.passed and r.max_severity == "HIGH")

        console.print(f"\n[bold]{_e(t('term.summary', lang))}[/]")
        console.print(f"  ✅ {_e(t('term.checks_ok', lang, count=passed))}")
        console.print(f"  ⚠️  {_e(t('term.potential_vulns', lang, count=warnings))}")

        if criticals:
            console.print(f"  [red bold]🔴 {_e(t('term.criticals', lang, count=criticals))}[/]")
        if highs:
            console.print(f"  [orange1 bold]🟠 {_e(t('term.highs', lang, count=highs))}[/]")
        if errors:
            console.print(f"  [bold]❌ {_e(t('term.errors', lang, count=len(errors)))}[/]")
        if skipped:
            console.print(f"  [dim]{_e(t('term.skipped', lang, count=len(skipped)))}[/]")
        if audit_is_complete(self.results):
            console.print(f"  [dim]{_e(t('status.audit_complete', lang))}[/]")
        else:
            console.print(f"  [bold]{_e(incomplete_label(self.results, lang))}[/] "
                          f"{_e(t('report.no_absence_proof', lang))}")
        console.print()

        # Exposition aux bots opportunistes : en tête dès qu'un signal existe.
        bots = opportunistic_exposure(self.results, lang)
        if bots["exposed"]:
            console.print(Panel("\n".join(_opportunistic_lines(bots, lang)),
                                title=f"🤖 {_e(bots['title'].upper())}",
                                border_style="magenta"))
            console.print()

        # Surface d'exposition : accès PROUVÉS groupés par classe (du pire au moindre)
        surface = exposure_surface(done, lang)
        if surface:
            console.print(f"[bold]🎯 {_e(t('term.surface_title', lang))}[/]")
            for b in surface:
                console.print(f"  {b['emoji']} [bold]{_e(b['label'])}[/] "
                              f"[dim]({len(b['findings'])})[/]")
                for cn, f in b["findings"]:
                    n = narrative(cn, f.get("message", ""), f, lang)
                    console.print(f"     • {_e(f['message'])}  [dim]→ {_e(n['data'])}[/]")
            console.print()

        # Réponse à incident mise en avant : indice de compromission relevé.
        incident = incident_block(self.results, lang)
        if incident["highlighted"]:
            console.print(Panel("\n".join(_incident_lines(incident, lang)),
                                title=_e(incident["title"].upper()),
                                border_style="red"))
            console.print()

        # Détail par check : on affiche la sévérité RÉELLE (max des findings)
        for result in self.results:
            if is_skipped(result):
                console.print(f"\n[dim]{_e(t('term.not_performed', lang))}[/] "
                              f"[bold]{_e(result.title)}[/] : "
                              f"{_e(skip_label(result, lang))}")
                continue
            if is_error(result):
                console.print(f"\n{SEVERITY_ICONS['ERROR']} "
                              f"[bold]{_e(t('term.error_tag', lang))}[/] "
                              f"[bold]{_e(result.title)}[/] : {_e(error_label(lang))}")
                for finding in result.findings:
                    console.print(f"  [dim]→ {_e(finding.get('message'))}[/]")
                continue
            display_sev = result.max_severity if result.findings else "INFO"
            icon = SEVERITY_ICONS.get(display_sev, "📋")
            color = SEVERITY_COLORS.get(display_sev, "white")
            status = SEVERITY_ICONS["PASSED"] if result.passed else icon

            console.print(f"\n[{color}]{status} [{color}][[bold]{display_sev}[/]][/] "
                          f"[bold]{_e(result.title)}[/]")
            console.print(f"  [dim]{_e(result.description)}[/dim]")

            for finding in result.findings:
                fcolor = SEVERITY_COLORS.get(finding["severity"], "white")
                ficom = SEVERITY_ICONS.get(finding["severity"], "•")
                tag = ("" if finding.get("confidence", "confirmed") == "confirmed"
                       else f"[dim]({_e(t('report.to_verify', lang))})[/] ")
                console.print(f"  [{fcolor}]{ficom} {tag}{_e(finding['message'])}[/]")
                if finding.get("evidence"):
                    console.print(f"    [dim]→ {_e(finding['evidence'][:150])}[/]")
                if finding.get("url"):
                    console.print(f"    [dim]→ {_e(finding['url'])}[/]")

        # Tableau récapitulatif final
        table = Table(box=box.SIMPLE, title=t("term.recap_title", lang))
        table.add_column(t("term.recap_severity", lang), style="bold")
        table.add_column(t("term.recap_count", lang), justify="right")

        for sev in SEVERITIES:
            count = sum(1 for r in done
                        for f in r.findings
                        if f["severity"] == sev)
            if count > 0:
                table.add_row(f"{SEVERITY_ICONS.get(sev, '')} {sev}", str(count))

        if table.row_count > 0:
            console.print()
            console.print(table)

        # Fraîcheur des données de vulnérabilités
        sources = freshness.from_results(self.results, lang)
        console.print()
        console.print(f"[dim]{_e(t('term.cve_data', lang, label=sources['cve']['label']))}[/]")
        console.print(f"[dim]{_e(sources['epss']['label'])}[/]")
        console.print(f"[dim]{_e(sources['kev']['label'])}[/]")

        _print_guidance_annex(console, incident, lang)

        console.print()
        return console.export_text()
