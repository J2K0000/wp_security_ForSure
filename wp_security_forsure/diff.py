"""Comparaison de deux rapports JSON de wp-security-forsure (commande ``diff``).

Aucune requête réseau : seuls les deux fichiers JSON sont lus.

Identité d'un constat : (check, message normalisé, URL normalisée). La
normalisation ignore la casse, les espaces multiples, la ponctuation finale du
message et la barre oblique finale de l'URL. Les constats restés sans
correspondance exacte sont ensuite appariés un à un sur une clé où les
nombres sont masqués : « 3 utilisateurs » et « 4 utilisateurs » désignent le
même constat (compteur mis à jour), pas une disparition suivie d'un ajout.

Résultat :
  - ``added``    : constats du nouveau rapport absents de l'ancien ;
  - ``resolved`` : constats de l'ancien rapport absents du nouveau ;
  - ``changed``  : constats présents des deux côtés dont la sévérité ou la
                   confiance a changé (``worsened`` : sévérité plus haute, ou
                   passage de « potential » à « confirmed »).

Seuls les contrôles réalisés (statut ``ok``) des DEUX rapports sont comparés :
un contrôle en erreur ou non lancé d'un côté n'a rien « résolu » ni
« ajouté » ; il est listé dans ``not_comparable``.

Régression critique (code de sortie 1) : au moins un constat CRITICAL
confirmé ajouté, ou un constat passé à CRITICAL confirmé alors qu'il ne
l'était pas.
"""

import json
import re
from typing import Dict, Iterable, List, Optional, Tuple

from .i18n import t
from .scanner.checks.base import SEVERITY_ORDER

_SPACES = re.compile(r"\s+")
_TRAILING = re.compile(r"[\s.;:,!]+$")
_DIGITS = re.compile(r"\d+")


class DiffError(ValueError):
    """Rapport illisible ou qui n'est pas un rapport JSON de l'outil."""


def load_report(path: str, lang: Optional[str] = None) -> dict:
    """Rapport JSON lu depuis ``path`` ; DiffError s'il est illisible ou
    s'il ne porte pas de liste ``results``."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiffError(t("diff.err_unreadable", lang, path=path, error=exc)) from exc
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise DiffError(t("diff.err_invalid", lang, path=path))
    return data


def _norm_text(value) -> str:
    text = _SPACES.sub(" ", str(value or "")).strip().lower()
    return _TRAILING.sub("", text)


def _norm_url(value) -> str:
    return _SPACES.sub("", str(value or "")).strip().lower().rstrip("/")


def finding_key(check: str, finding: dict) -> Tuple[str, str, str]:
    """Clé exacte normalisée d'un constat."""
    return (str(check or ""), _norm_text(finding.get("message")),
            _norm_url(finding.get("url")))


def fuzzy_key(check: str, finding: dict) -> Tuple[str, str, str]:
    """Clé tolérante : nombres masqués (compteurs, identifiants)."""
    check, message, url = finding_key(check, finding)
    return check, _DIGITS.sub("#", message), _DIGITS.sub("#", url)


def _status(result: dict) -> str:
    return str(result.get("status") or "ok")


def _entries(report: dict, comparable: Iterable[str]) -> List[dict]:
    allowed = set(comparable)
    out = []
    for r in report.get("results") or []:
        if not isinstance(r, dict) or r.get("check_name") not in allowed:
            continue
        for f in r.get("findings") or []:
            if not isinstance(f, dict):
                continue
            out.append({
                "check": r.get("check_name"),
                "title": r.get("title") or r.get("check_name"),
                "message": f.get("message", ""),
                "severity": f.get("severity", "INFO"),
                "confidence": f.get("confidence", "confirmed"),
                "url": f.get("url", ""),
            })
    return out


def _checks_by_status(report: dict) -> Dict[str, str]:
    return {r.get("check_name"): _status(r)
            for r in report.get("results") or []
            if isinstance(r, dict) and r.get("check_name")}


def _rank(severity: str) -> int:
    """Rang de gravité : plus petit = plus grave (CRITICAL = 0)."""
    return SEVERITY_ORDER.get(str(severity or "").upper(), len(SEVERITY_ORDER))


def is_confirmed_critical(entry: dict) -> bool:
    return (str(entry.get("severity", "")).upper() == "CRITICAL"
            and entry.get("confidence", "confirmed") == "confirmed")


def _worsened(old: dict, new: dict) -> bool:
    if _rank(new["severity"]) < _rank(old["severity"]):
        return True
    return (_rank(new["severity"]) == _rank(old["severity"])
            and old["confidence"] != "confirmed" and new["confidence"] == "confirmed")


def _match(old: List[dict], new: List[dict], keyfn) -> Tuple[List[Tuple[dict, dict]], List[dict], List[dict]]:
    """Appariement un à un par clé, dans l'ordre des rapports."""
    pool: Dict[tuple, List[dict]] = {}
    for entry in old:
        pool.setdefault(keyfn(entry["check"], entry), []).append(entry)
    pairs, unmatched_new = [], []
    for entry in new:
        bucket = pool.get(keyfn(entry["check"], entry))
        if bucket:
            pairs.append((bucket.pop(0), entry))
        else:
            unmatched_new.append(entry)
    unmatched_old = [e for bucket in pool.values() for e in bucket]
    # Ordre stable : celui de l'ancien rapport.
    order = {id(e): i for i, e in enumerate(old)}
    unmatched_old.sort(key=lambda e: order[id(e)])
    return pairs, unmatched_old, unmatched_new


def compare(old_report: dict, new_report: dict) -> dict:
    """Différences entre deux rapports JSON (voir l'en-tête du module)."""
    old_status = _checks_by_status(old_report)
    new_status = _checks_by_status(new_report)
    comparable = sorted(n for n in set(old_status) & set(new_status)
                        if old_status[n] == "ok" and new_status[n] == "ok")
    # Un check présent d'un seul côté (ajouté ou retiré de --checks) est
    # comparable s'il a été réalisé : ses constats sont ajoutés ou résolus.
    only_new = sorted(n for n in set(new_status) - set(old_status)
                      if new_status[n] == "ok")
    only_old = sorted(n for n in set(old_status) - set(new_status)
                      if old_status[n] == "ok")
    not_comparable = sorted(
        n for n in set(old_status) | set(new_status)
        if n not in comparable and n not in only_new and n not in only_old)

    old = _entries(old_report, comparable + only_old)
    new = _entries(new_report, comparable + only_new)
    pairs, old_left, new_left = _match(old, new, finding_key)
    fuzzy_pairs, resolved, added = _match(old_left, new_left, fuzzy_key)
    pairs += fuzzy_pairs

    changed, unchanged = [], 0
    for before, after in pairs:
        if (before["severity"] == after["severity"]
                and before["confidence"] == after["confidence"]):
            unchanged += 1
            continue
        changed.append({
            "check": after["check"], "title": after["title"],
            "message": after["message"], "url": after["url"],
            "old": {"severity": before["severity"], "confidence": before["confidence"],
                    "message": before["message"]},
            "new": {"severity": after["severity"], "confidence": after["confidence"]},
            "worsened": _worsened(before, after),
        })

    regressions = ([e for e in added if is_confirmed_critical(e)]
                   + [c for c in changed
                      if is_confirmed_critical(c["new"])
                      and not is_confirmed_critical(c["old"])])
    return {
        "old": dict(old_report.get("scan") or {}),
        "new": dict(new_report.get("scan") or {}),
        "summary": {
            "added": len(added),
            "resolved": len(resolved),
            "changed": len(changed),
            "unchanged": unchanged,
            "critical_regressions": len(regressions),
            "regression": bool(regressions),
        },
        "added": added,
        "resolved": resolved,
        "changed": changed,
        "not_comparable": not_comparable,
    }


def exit_code(diff: dict) -> int:
    """0 : aucune régression critique confirmée ; 1 : au moins une."""
    return 1 if diff["summary"]["regression"] else 0


def _scan_line(scan: dict) -> str:
    parts = [str(scan.get(k)) for k in ("target", "date", "tool") if scan.get(k)]
    return " · ".join(parts) or "?"


def render_text(diff: dict, lang: Optional[str] = None) -> str:
    """Rendu texte (format terminal) : une ligne par constat, préfixée par
    + (ajouté), - (résolu) ou ~ (modifié)."""
    s = diff["summary"]
    lines = [t("diff.title", lang),
             f"  {t('diff.old', lang)} {_scan_line(diff['old'])}",
             f"  {t('diff.new', lang)} {_scan_line(diff['new'])}", ""]

    def finding_line(mark, e, sev=None):
        tag = "" if e.get("confidence", "confirmed") == "confirmed" else \
            f" ({t('report.to_verify', lang)})"
        return (f"  {mark} [{sev or e['severity']}]{tag} {e['message']}"
                f"  ({e['check']}{', ' + e['url'] if e.get('url') else ''})")

    if not (diff["added"] or diff["resolved"] or diff["changed"]):
        lines.append(t("diff.none", lang))
    if diff["added"]:
        lines.append(t("diff.added", lang, count=s["added"]))
        lines += [finding_line("+", e) for e in diff["added"]]
        lines.append("")
    if diff["resolved"]:
        lines.append(t("diff.resolved", lang, count=s["resolved"]))
        lines += [finding_line("-", e) for e in diff["resolved"]]
        lines.append("")
    if diff["changed"]:
        lines.append(t("diff.changed", lang, count=s["changed"]))
        for c in diff["changed"]:
            arrow = (f"{c['old']['severity']}/{c['old']['confidence']} -> "
                     f"{c['new']['severity']}/{c['new']['confidence']}")
            mark = "!" if c["worsened"] else "~"
            lines.append(f"  {mark} [{arrow}] {c['message']}  ({c['check']})")
        lines.append("")
    lines.append(t("diff.unchanged", lang, count=s["unchanged"]))
    lines.append(t("diff.regression", lang, count=s["critical_regressions"])
                 if s["regression"] else t("diff.no_regression", lang))
    return "\n".join(lines) + "\n"


def render_json(diff: dict) -> str:
    from .scanner.redact import redact_obj
    return json.dumps(redact_obj(diff), indent=2, ensure_ascii=False)


def render_markdown(diff: dict, lang: Optional[str] = None) -> str:
    """Compact Markdown rendering of a diff, optimized for LLMs."""
    from .scanner.redact import redact_text
    s = diff["summary"]
    lines = [
        "---",
        f"added: {s['added']}",
        f"resolved: {s['resolved']}",
        f"changed: {s['changed']}",
        f"unchanged: {s['unchanged']}",
        f"critical_regressions: {s['critical_regressions']}",
        f"regression: {'true' if s['regression'] else 'false'}",
        f"exit_code: {exit_code(diff)}",
        "---",
        "",
        f"# {t('diff.title', lang)}",
        f"- **{t('diff.old', lang)}** {_scan_line(diff['old'])}",
        f"- **{t('diff.new', lang)}** {_scan_line(diff['new'])}",
        "",
    ]

    def _entry(e: dict) -> str:
        conf = "CONFIRMED" if e.get("confidence", "confirmed") == "confirmed" else "POTENTIAL"
        url_part = f" ({e['url']})" if e.get("url") else ""
        return f"- **[{e['severity']} / {conf}]** `{e['check']}`: {e['message']}{url_part}"

    if not (diff["added"] or diff["resolved"] or diff["changed"]):
        lines.append(t("diff.none", lang))
        lines.append("")
    if diff["added"]:
        lines.append(f"## {t('diff.added', lang, count=s['added'])}")
        lines += [_entry(e) for e in diff["added"]]
        lines.append("")
    if diff["resolved"]:
        lines.append(f"## {t('diff.resolved', lang, count=s['resolved'])}")
        lines += [_entry(e) for e in diff["resolved"]]
        lines.append("")
    if diff["changed"]:
        lines.append(f"## {t('diff.changed', lang, count=s['changed'])}")
        for c in diff["changed"]:
            arrow = (f"{c['old']['severity']}/{c['old']['confidence']} -> "
                     f"{c['new']['severity']}/{c['new']['confidence']}")
            flag = " [WORSENED]" if c["worsened"] else ""
            lines.append(f"- **[{arrow}]**{flag} `{c['check']}`: {c['message']}")
        lines.append("")
    if diff.get("not_comparable"):
        heading = "Contrôles non comparables" if lang == "fr" else "Not Comparable Checks"
        lines.append(f"## {heading}")
        lines.append("- " + ", ".join(f"`{n}`" for n in diff["not_comparable"]))
        lines.append("")
    lines.append(t("diff.unchanged", lang, count=s["unchanged"]))
    lines.append("**" + (t("diff.regression", lang, count=s["critical_regressions"])
                         if s["regression"] else t("diff.no_regression", lang)) + "**")
    return redact_text("\n".join(lines) + "\n")
