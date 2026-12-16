"""Textes de conduite communs aux trois rapports (terminal, JSON, HTML).

Source unique, pour que les trois formats disent la même chose :
  - réponse à incident (SEC-17) : mise en avant quand le rapport contient un
    indice de compromission, sinon en annexe « En cas de compromission » ;
  - « Ce que cet audit ne peut pas voir » (SEC-15), toujours présent ;
  - recommandations permanentes, dont la double authentification.

Indice de compromission : constat d'un contrôle réalisé (statut ok), hors
INFO, soit issu de malware_detection, cloaking_seo_spam ou nulled_plugins et
confirmé ou de sévérité HIGH ou CRITICAL, soit dont le message signale un
contenu injecté (quel que soit le contrôle). Une classe de vulnérabilité
(« SQL Injection » d'une CVE, « tag injection » d'un en-tête CSP) n'est pas
un contenu injecté. Une simple exposition relevée par malware_detection
(« information disclosure ») n'en est pas un non plus.

Textes bilingues (``TEXTS``, anglais par défaut) : chaque fonction prend la
langue du rapport. Les constantes de module (INCIDENT_STEPS...) gardent les
textes de la langue par défaut.
"""

import re
from typing import Iterable, List

from ...i18n import DEFAULT_LANG, normalize_lang
from ..status import ok_results

TEXTS = {
    "fr": {
        # ── Réponse à incident ──
        "incident_title": "Réponse à incident",
        "incident_annex_title": "En cas de compromission",
        "incident_lead": ("Le rapport contient au moins un indice de compromission. "
                          "Suivre ces étapes dans l'ordre, sans attendre."),
        "incident_annex_lead": ("Aucun indice de compromission dans ce rapport. Si le "
                                "site venait à l'être, suivre ces étapes dans l'ordre."),
        "incident_steps": (
            "Mettre le site hors ligne ou en maintenance.",
            "Changer tous les accès : hébergement, SFTP ou FTP, base de données, tous "
            "les comptes administrateurs, clés et sels de wp-config.php, clés d'API.",
            "Restaurer une sauvegarde antérieure à l'infection.",
            "Mettre à jour le cœur, les plugins et les thèmes, et supprimer ceux qui "
            "ne servent pas.",
            "Vérifier l'intégrité côté serveur : wp core verify-checksums, wp plugin "
            "verify-checksums, le dossier wp-content/mu-plugins/, les drop-ins, les "
            "fichiers .user.ini, la liste des administrateurs et les options.",
            "Remettre le site en ligne.",
            "Demander un réexamen dans Google Search Console.",
        ),
        "incident_warning": (
            "Ne pas se contenter de supprimer le fichier suspect : ces infections se "
            "réinstallent depuis plusieurs emplacements."),
        # ── Ce que cet audit ne peut pas voir ──
        "audit_limits_title": "Ce que cet audit ne peut pas voir",
        "audit_limits_lead": ("Audit externe en lecture seule : ces points échappent à "
                              "toute observation de l'extérieur. L'absence de constat "
                              "ne les couvre pas."),
        "audit_limits": (
            "Les attaques actives ne sont pas rejouées : force brute sur la "
            "connexion, réutilisation de mots de passe divulgués, exploitation d'une "
            "faille, téléversement de fichier, injection de code. L'audit montre ce "
            "qui les rend possibles (connexion et XML-RPC exposés, comptes "
            "énumérables, versions vulnérables) ; la résistance du site se vérifie par "
            "un test d'intrusion sous contrat.",
            "Un site déjà compromis : code logé dans le functions.php du thème, les "
            "mu-plugins, les drop-ins, la base de données ou les tâches planifiées.",
            "Les injections servies seulement à certains visiteurs ne sont vues "
            "qu'en partie. L'audit compare plusieurs profils de visite (Referer, "
            "mobile, langue, cookie de connexion, seconde visite) et n'exécute le "
            "JavaScript qu'avec l'option --render. Il ne voit pas le cloaking qui "
            "vérifie l'adresse IP de Googlebot, ni le ciblage par pays ou par adresse "
            "IP : toutes les visites partent de la même adresse.",
            "Les versions masquées : un composant dont la version n'est pas publiée "
            "échappe à la comparaison avec les vulnérabilités connues.",
            "Ce qui se trouve derrière une authentification.",
            "Les sauvegardes hors serveur et leur restauration.",
            "Les rubriques Sécurité et Actions manuelles de Google Search Console : "
            "sans API, elles se consultent dans la propriété du site. Le Transparency "
            "Report de Google (navigation sécurisée) les complète.",
        ),
        # ── Recommandations permanentes ──
        "recommendations_title": "Recommandation permanente",
        "recommendations_subtitle": "À vérifier par le propriétaire",
        "recommendations": (
            {
                "id": "2fa_admins",
                "title": "Double authentification sur chaque compte administrateur",
                "text": (
                    "Son activation, compte par compte, ne se voit pas de "
                    "l'extérieur : une extension 2FA détectée ne prouve pas que chaque "
                    "administrateur l'utilise. À vérifier dans l'administration."),
            },
            {
                "id": "login_limits",
                "title": "Limiter les tentatives de connexion",
                "text": (
                    "La force brute vise wp-login.php et xmlrpc.php. L'audit ne "
                    "l'essaie pas : vérifier qu'une limitation des tentatives, un pare-"
                    "feu applicatif ou la désactivation de XML-RPC (s'il ne sert pas) "
                    "est en place."),
            },
            {
                "id": "remove_unused",
                "title": "Supprimer ce qui ne sert pas",
                "text": (
                    "Une extension ou un thème désactivé reste exploitable tant que "
                    "ses fichiers sont sur le serveur : supprimer ce qui ne sert pas, "
                    "mettre à jour le reste, et ne garder ni compte « admin » ni compte "
                    "de test."),
            },
            {
                "id": "server_side",
                "title": "Durcir côté serveur",
                "text": (
                    "Invisible de l'extérieur : interdire l'éditeur de fichiers de "
                    "l'administration (DISALLOW_FILE_EDIT), interdire l'exécution de "
                    "PHP dans wp-content/uploads/, tenir PHP sur une version encore "
                    "supportée, garder une sauvegarde hors du serveur et l'avoir "
                    "restaurée une fois."),
            },
        ),
    },
    "en": {
        # ── Incident response ──
        "incident_title": "Incident response",
        "incident_annex_title": "If the site is compromised",
        "incident_lead": ("The report contains at least one indicator of compromise. "
                          "Follow these steps in order, without waiting."),
        "incident_annex_lead": ("No indicator of compromise in this report. Should the "
                                "site ever be compromised, follow these steps in order."),
        "incident_steps": (
            "Take the site offline or put it in maintenance mode.",
            "Change every access: hosting, SFTP or FTP, database, every "
            "administrator account, wp-config.php keys and salts, API keys.",
            "Restore a backup made before the infection.",
            "Update the core, plugins and themes, and delete the ones that are "
            "not used.",
            "Check integrity on the server: wp core verify-checksums, wp plugin "
            "verify-checksums, the wp-content/mu-plugins/ folder, drop-ins, "
            ".user.ini files, the administrator list and the options.",
            "Put the site back online.",
            "Request a review in Google Search Console.",
        ),
        "incident_warning": (
            "Do not just delete the suspicious file: these infections reinstall "
            "themselves from several locations."),
        # ── What this audit cannot see ──
        "audit_limits_title": "What this audit cannot see",
        "audit_limits_lead": ("External read-only audit: these points cannot be "
                              "observed from outside. A missing finding does not "
                              "cover them."),
        "audit_limits": (
            "Active attacks are not replayed: login brute force, reuse of leaked "
            "passwords, exploitation of a flaw, file upload, code injection. The "
            "audit shows what makes them possible (exposed login and XML-RPC, "
            "enumerable accounts, vulnerable versions); the site's resistance is "
            "verified by a penetration test under contract.",
            "An already compromised site: code hidden in the theme's "
            "functions.php, mu-plugins, drop-ins, the database or scheduled tasks.",
            "Injections served only to some visitors are only partly seen. The "
            "audit compares several visit profiles (Referer, mobile, language, "
            "login cookie, second visit) and only runs JavaScript with the "
            "--render option. It does not see cloaking that checks Googlebot's IP "
            "address, nor targeting by country or IP address: every visit comes "
            "from the same address.",
            "Hidden versions: a component whose version is not published escapes "
            "the comparison with known vulnerabilities.",
            "What sits behind an authentication.",
            "Off-server backups and their restoration.",
            "The Security and Manual actions sections of Google Search Console: "
            "with no API, they are read in the site's property. Google's "
            "Transparency Report (Safe Browsing) complements them.",
        ),
        # ── Standing recommendations ──
        "recommendations_title": "Standing recommendation",
        "recommendations_subtitle": "For the owner to verify",
        "recommendations": (
            {
                "id": "2fa_admins",
                "title": "Two-factor authentication on every administrator account",
                "text": (
                    "Whether it is on, account by account, cannot be seen from "
                    "outside: a detected 2FA plugin does not prove that every "
                    "administrator uses it. Check it in the dashboard."),
            },
            {
                "id": "login_limits",
                "title": "Limit login attempts",
                "text": (
                    "Brute force targets wp-login.php and xmlrpc.php. The audit "
                    "does not try it: check that login attempt limiting, a web "
                    "application firewall or disabling XML-RPC (if unused) is in "
                    "place."),
            },
            {
                "id": "remove_unused",
                "title": "Remove what is not used",
                "text": (
                    "A deactivated plugin or theme stays exploitable as long as "
                    "its files are on the server: delete what is not used, update "
                    "the rest, and keep neither an \"admin\" account nor a "
                    "test account."),
            },
            {
                "id": "server_side",
                "title": "Harden the server side",
                "text": (
                    "Invisible from outside: disable the dashboard file editor "
                    "(DISALLOW_FILE_EDIT), forbid PHP execution in "
                    "wp-content/uploads/, keep PHP on a supported version, keep a "
                    "backup off the server and restore it once."),
            },
        ),
    },
}


def text(key: str, lang=None):
    """Texte ``key`` de ce module dans la langue ``lang`` (repli : anglais)."""
    return TEXTS.get(normalize_lang(lang), TEXTS[DEFAULT_LANG])[key]


# Constantes de la langue par défaut (anglais), pour compatibilité.
INCIDENT_TITLE = text("incident_title")
INCIDENT_ANNEX_TITLE = text("incident_annex_title")
INCIDENT_LEAD = text("incident_lead")
INCIDENT_ANNEX_LEAD = text("incident_annex_lead")
INCIDENT_STEPS = text("incident_steps")
INCIDENT_WARNING = text("incident_warning")
AUDIT_LIMITS_TITLE = text("audit_limits_title")
AUDIT_LIMITS_LEAD = text("audit_limits_lead")
AUDIT_LIMITS = text("audit_limits")
RECOMMENDATIONS_TITLE = text("recommendations_title")
RECOMMENDATIONS_SUBTITLE = text("recommendations_subtitle")
RECOMMENDATIONS = text("recommendations")

COMPROMISE_CHECKS = frozenset({"malware_detection", "cloaking_seo_spam",
                               "nulled_plugins", "visit_profiles",
                               "client_injection", "browser_render"})
_SEVERE = frozenset({"HIGH", "CRITICAL"})
# Contenu injecté (participe), pas une classe de vulnérabilité (« injection »).
_INJECTED = re.compile(r"\binject(?:é|ée|és|ées|e|ee|es|ees|ed|ing)\b", re.I)
_NOT_COMPROMISE = re.compile(r"information disclosure|divulgation d'information",
                             re.I)


def is_compromise_indicator(check_name: str, finding: dict) -> bool:
    """True si le constat est un indice de compromission (voir le module)."""
    severity = finding.get("severity", "INFO")
    if severity == "INFO":
        return False
    message = str(finding.get("message", ""))
    confirmed = finding.get("confidence", "confirmed") == "confirmed"
    if check_name in COMPROMISE_CHECKS and (confirmed or severity in _SEVERE):
        return not _NOT_COMPROMISE.search(message)
    return bool(_INJECTED.search(message)) and (confirmed or severity in _SEVERE)


def compromise_indicators(results: Iterable) -> List[dict]:
    """Indices de compromission des contrôles réalisés."""
    return [
        {"check": r.check_name, "message": f.get("message", ""),
         "severity": f.get("severity", "INFO"),
         "confidence": f.get("confidence", "confirmed")}
        for r in ok_results(list(results or []))
        for f in (r.findings or [])
        if is_compromise_indicator(r.check_name, f)
    ]


def incident_block(results: Iterable, lang=None) -> dict:
    """Bloc de réponse à incident (clé JSON « incident_response »).

    ``placement`` est un identifiant stable, indépendant de la langue :
    ``top`` (mis en avant) ou ``annex``."""
    indicators = compromise_indicators(results)
    highlighted = bool(indicators)
    return {
        "highlighted": highlighted,
        "placement": "top" if highlighted else "annex",
        "title": text("incident_title" if highlighted else "incident_annex_title", lang),
        "lead": text("incident_lead" if highlighted else "incident_annex_lead", lang),
        "indicators": indicators,
        "steps": list(text("incident_steps", lang)),
        "warning": text("incident_warning", lang),
    }


def audit_limits_block(lang=None) -> dict:
    """Bloc « Ce que cet audit ne peut pas voir » (clé JSON « audit_limits »)."""
    return {"title": text("audit_limits_title", lang),
            "lead": text("audit_limits_lead", lang),
            "items": list(text("audit_limits", lang))}


def recommendations_block(lang=None) -> List[dict]:
    """Recommandations permanentes (clé JSON « recommendations »)."""
    return [dict(r) for r in text("recommendations", lang)]
