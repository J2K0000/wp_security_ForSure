"""Reporters : génèrent la sortie du scan dans différents formats."""

import copy
from typing import List, Optional
from ..checks.base import CheckResult
from ..redact import redact_obj, redact_text
from ...i18n import (CHECK_TEXTS, check_description, check_title,
                     lang_from_config)

# Formats de rapport acceptés par --format (md et llm sont des alias de markdown).
FORMATS = ("terminal", "json", "html", "sarif", "markdown", "md", "llm")


def get_reporter(format_name: str, results: List[CheckResult],
                 target: str, config: dict):
    """Factory : retourne le reporter approprié."""
    if format_name == "json":
        from .json_reporter import JSONReporter
        return JSONReporter(results, target, config)
    elif format_name == "html":
        from .html_reporter import HTMLReporter
        return HTMLReporter(results, target, config)
    elif format_name == "sarif":
        from .sarif_reporter import SARIFReporter
        return SARIFReporter(results, target, config)
    elif format_name in ("markdown", "md", "llm"):
        from .markdown_reporter import MarkdownReporter
        return MarkdownReporter(results, target, config)
    else:
        from .terminal_reporter import TerminalReporter
        return TerminalReporter(results, target, config)


def redacted_results(results: List[CheckResult],
                     lang: Optional[str] = None) -> List[CheckResult]:
    """Copies des résultats dont chaque texte est passé au masquage des
    secrets (défense en profondeur : un check qui aurait recopié un secret
    brut ne le fait pas fuiter dans le rapport). Les originaux sont intacts ;
    les attributs d'instance (statut, fraîcheur des données) sont conservés.
    Titre et description du check sont donnés dans la langue ``lang``
    (catalogue i18n, repli sur le texte du check)."""
    out = []
    for r in results or []:
        c = copy.copy(r)
        c.findings = [redact_obj(f) for f in (r.findings or [])]
        c.title = redact_text(_localized(r, "title", lang))
        c.description = redact_text(_localized(r, "description", lang))
        out.append(c)
    return out


def _localized(result, field: str, lang: Optional[str]) -> str:
    """Titre ou description d'un résultat dans la langue du rapport, quand le
    texte est celui que le check déclare (ou une de ses traductions). Un
    texte propre au résultat (titre construit à l'exécution) est conservé."""
    current = getattr(result, field, "") or ""
    name = getattr(result, "check_name", "") or ""
    from ..engine import CHECK_REGISTRY   # import tardif : pas de cycle
    cls = CHECK_REGISTRY.get(name)
    known = set((CHECK_TEXTS.get(name) or {}).get(field, {}).values())
    if cls is not None:
        known.add(getattr(cls, field, None))
    if not current or current in known:
        localize = check_title if field == "title" else check_description
        return localize(name, current, lang)
    return current


class BaseReporter:
    """Classe de base pour les reporters.

    Tout reporter travaille sur des copies masquées : dernier passage avant
    le rendu, quel que soit le format."""

    def __init__(self, results: List[CheckResult], target: str, config: dict):
        self.config = config or {}
        # Langue du rapport : clé ``lang`` de la configuration (anglais par défaut).
        self.lang = lang_from_config(self.config)
        self.results = redacted_results(results, self.lang)
        self.target = redact_text(target)

    def generate(self) -> str:
        raise NotImplementedError
