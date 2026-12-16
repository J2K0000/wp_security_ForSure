"""Statut d'exécution des contrôles et complétude de l'audit.

Un contrôle qui plante, ou une cible injoignable, ne doit jamais passer pour un
contrôle conforme. Le moteur pose donc sur chaque ``CheckResult`` un statut
``ok`` ou ``error``. Un contrôle de niveau 2 (chemins devinés) non lancé faute
de ``--authorized`` reçoit ``skipped`` : ni échec ni conformité, il ne compte
ni dans les conformes ni dans les erreurs et ne change pas le code de sortie.
``CheckResult`` (checks/base.py) ne déclare pas encore ce champ : il est posé comme attribut d'instance et lu ici avec la valeur par
défaut ``ok``, ce qui reste compatible avec un futur champ déclaré.
"""

from ..i18n import pick, t

STATUS_OK = "ok"
STATUS_ERROR = "error"
STATUS_SKIPPED = "skipped"

_STATUS_KEYS = {
    STATUS_OK: "status.ok",
    STATUS_ERROR: "status.error",
    STATUS_SKIPPED: "status.skipped",
}
# Libellés par défaut (anglais) ; status_label(status, lang) pour une langue.
STATUS_LABELS = {status: t(key) for status, key in _STATUS_KEYS.items()}
ERROR_LABEL = STATUS_LABELS[STATUS_ERROR]


def status_label(status: str, lang=None) -> str:
    """Libellé d'un statut dans la langue du rapport."""
    return t(_STATUS_KEYS[status], lang)


def error_label(lang=None) -> str:
    return status_label(STATUS_ERROR, lang)


def get_status(result) -> str:
    """Statut d'un résultat (``ok`` par défaut)."""
    return getattr(result, "status", None) or STATUS_OK


def set_status(result, status: str):
    """Pose le statut sur le résultat et le renvoie (chaînable)."""
    if status not in STATUS_LABELS:
        raise ValueError(f"statut invalide: {status!r}")
    result.status = status
    return result


def is_error(result) -> bool:
    return get_status(result) == STATUS_ERROR


def error_results(results) -> list:
    return [r for r in results if is_error(r)]


def skip_label(result, lang=None) -> str:
    """Pourquoi un contrôle n'a pas été lancé : faute de --authorized par
    défaut, ou passe facultative non demandée (attribut ``skip_reason`` :
    texte, ou dictionnaire {langue: texte})."""
    reason = getattr(result, "skip_reason", None)
    if isinstance(reason, dict) and reason:
        return pick(reason, lang)
    return reason or status_label(STATUS_SKIPPED, lang)


def is_skipped(result) -> bool:
    return get_status(result) == STATUS_SKIPPED


def skipped_results(results) -> list:
    return [r for r in results if is_skipped(r)]


def ok_results(results) -> list:
    """Contrôles réalisés (ni en erreur, ni non lancés faute de --authorized)."""
    return [r for r in results if get_status(r) == STATUS_OK]


def audit_is_complete(results) -> bool:
    """Complet = au moins un contrôle exécuté et aucun en erreur. Un contrôle
    « skipped » est neutre : il ne rend l'audit ni complet ni incomplet."""
    return bool(ok_results(results)) and not error_results(results)


def incomplete_label(results, lang=None) -> str:
    """Phrase courte « audit incomplet » pour les rapports."""
    errors = error_results(results)
    if not errors and not ok_results(results):
        return t("status.incomplete_none", lang)
    return t("status.incomplete_errors", lang, count=len(errors))
