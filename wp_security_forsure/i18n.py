"""Lightweight internationalisation of the interface (English by default).

What is translated here: CLI help and messages, check statuses, report
headings and labels (terminal, JSON, HTML, SARIF, diff), access levels, data
freshness labels and check titles and descriptions. Long structured texts
(incident response steps, attacker-access narratives) live, bilingual, in
their own modules (``reporters/guidance.py``, ``reporters/impact.py``) and are
selected with :func:`pick`.

What is NOT translated: the findings produced by the checks (message,
evidence) are written in the check's source language. A report in English can
therefore quote a finding written in French.

Usage::

    from wp_security_forsure.i18n import t
    t("report.saved", "fr", path="report.html")

Every key carries both languages (``tests/test_i18n.py`` enforces it). An
unknown key raises ``KeyError``: a missing translation fails fast in tests
instead of showing a raw key in a report.
"""

from typing import Any, Mapping, Optional

DEFAULT_LANG = "en"
SUPPORTED_LANGS = ("en", "fr")


def normalize_lang(lang: Optional[str]) -> str:
    """'fr', 'FR', 'fr-FR', 'fr_CA' -> 'fr'; anything unknown -> default."""
    code = str(lang or "").strip().lower().replace("_", "-").split("-", 1)[0]
    return code if code in SUPPORTED_LANGS else DEFAULT_LANG


def lang_from_config(config: Optional[Mapping]) -> str:
    """Report language of an audit configuration (key ``lang``)."""
    return normalize_lang((config or {}).get("lang"))


def pick(variants: Mapping[str, Any], lang: Optional[str] = None) -> Any:
    """Value of ``variants`` for ``lang``, falling back to English."""
    code = normalize_lang(lang)
    if code in variants:
        return variants[code]
    return variants[DEFAULT_LANG]


def t(key: str, lang: Optional[str] = None, **kwargs) -> str:
    """Translated message ``key``, formatted with ``kwargs``."""
    text = pick(MESSAGES[key], lang)
    return text.format(**kwargs) if kwargs else text


def check_text(name: str, field: str, fallback: str = "",
               lang: Optional[str] = None) -> str:
    """Localised ``title`` or ``description`` of a check (fallback: the
    text declared by the check class)."""
    entry = CHECK_TEXTS.get(name)
    if entry and field in entry:
        return pick(entry[field], lang)
    return fallback


def check_title(name: str, fallback: str = "", lang: Optional[str] = None) -> str:
    return check_text(name, "title", fallback or name, lang)


def check_description(name: str, fallback: str = "",
                      lang: Optional[str] = None) -> str:
    return check_text(name, "description", fallback, lang)


# ── Check titles and descriptions ──────────────────────────────────────────

def _tx(title_en, title_fr, desc_en, desc_fr):
    return {"title": {"en": title_en, "fr": title_fr},
            "description": {"en": desc_en, "fr": desc_fr}}


CHECK_TEXTS = {
    "reachability": _tx(
        "Target unreachable", "Cible injoignable",
        "Reachability probe run before the audit.",
        "Sonde de joignabilité effectuée avant l'audit."),
    "auth_bypass_state": _tx(
        "Conditional auth bypasses (runtime state / weak secret)",
        "Auth-bypass conditionnés (état runtime / secret faible)",
        "Behavioural, non-destructive black-box detection of auth bypasses and "
        "privilege escalations whose exploitability depends on a runtime state "
        "or a weak secret: Really Simple Security (CVE-2024-10924, REST 2FA) "
        "and LiteSpeed Cache (CVE-2024-28000, role simulation hash).",
        "Détection comportementale (boîte noire, non destructive) des "
        "auth-bypass et élévations de privilège dont l'exploitabilité dépend "
        "d'un état runtime ou d'un secret faible : Really Simple Security "
        "(CVE-2024-10924, 2FA REST) et LiteSpeed Cache (CVE-2024-28000, hash "
        "de simulation de rôle)."),
    "browser_render": _tx(
        "JavaScript rendering (isolated Chromium)",
        "Rendu JavaScript (Chromium isolé)",
        "Optional pass (--render): the page runs in Chromium, sandbox on, "
        "read-only. Captures clipboard writes, blockchain calls, JavaScript "
        "redirects and fake CAPTCHA overlays.",
        "Passe facultative (--render) : la page s'exécute dans Chromium, bac à "
        "sable actif, en lecture seule. Capture les écritures dans le "
        "presse-papiers, les appels de blockchain, les redirections JavaScript "
        "et les superpositions de faux CAPTCHA."),
    "brute_force_login": _tx(
        "Brute force & login protection",
        "Force brute et protection de la connexion",
        "Checks login page exposure, user enumeration vectors, XML-RPC abuse "
        "potential, rate limiting, 2FA presence and HTTPS enforcement on the "
        "login page.",
        "Vérifie l'exposition de la page de connexion, les vecteurs "
        "d'énumération des utilisateurs, l'abus possible de XML-RPC, la "
        "limitation des tentatives, la présence d'une 2FA et le HTTPS imposé "
        "sur la page de connexion."),
    "client_injection": _tx(
        "Browser-side injections (ClickFix, EtherHiding)",
        "Injections côté navigateur (ClickFix, EtherHiding)",
        "Searches the scripts served to visitors (inline, data:, the site's "
        ".js files, unknown third-party scripts) for the published signatures "
        "of the ClickFix fake CAPTCHA and of EtherHiding loaders that read "
        "their payload from a blockchain.",
        "Cherche dans les scripts servis aux visiteurs (en ligne, data:, "
        "fichiers .js du site, scripts tiers inconnus) les signatures publiées "
        "du faux CAPTCHA ClickFix et des chargeurs EtherHiding qui lisent leur "
        "charge sur une blockchain."),
    "cloaking_seo_spam": _tx(
        "Cloaking & SEO spam detection",
        "Cloaking et spam SEO",
        "Compares the home page as seen by a visitor and by Googlebot, and "
        "looks for spam markers (Japanese characters, pharma, counterfeit or "
        "betting terms) revealing a Japanese keyword hack or a stealth "
        "defacement.",
        "Compare le rendu de la page d'accueil vu par un visiteur et par "
        "Googlebot, et recherche des marqueurs de spam (caractères japonais, "
        "termes pharma/contrefaçon/paris) signalant un Japanese Keyword Hack "
        "ou un défacement furtif."),
    "core_branch": _tx(
        "Core version and branch (wordpress.org)",
        "Version du cœur et branche (wordpress.org)",
        "Compares the detected core version with the statuses published by "
        "wordpress.org (insecure, outdated, latest) and with the latest "
        "release of its branch.",
        "Compare la version du cœur détectée aux statuts publiés par "
        "wordpress.org (insecure, outdated, latest) et à la dernière version "
        "de sa branche."),
    "database_exposure": _tx(
        "Database & configuration exposure",
        "Exposition de la base de données et de la configuration",
        "Checks for exposed SQL dumps, plugin backup directories, phpMyAdmin "
        "or Adminer installations, environment file leaks, default table "
        "prefix leakage and database error disclosure.",
        "Recherche les dumps SQL exposés, les dossiers de sauvegarde "
        "d'extensions, les installations phpMyAdmin ou Adminer, les fuites de "
        "fichiers d'environnement, le préfixe de tables par défaut et les "
        "erreurs de base de données affichées."),
    "email_auth": _tx(
        "Email authentication (SPF / DKIM / DMARC)",
        "Authentification email (SPF / DKIM / DMARC)",
        "Checks the domain's SPF, DMARC and DKIM: a missing or permissive "
        "setup makes email spoofing (phishing) easier.",
        "Vérifie SPF, DMARC et DKIM du domaine, une configuration absente ou "
        "permissive facilite l'usurpation d'email (phishing)."),
    "file_exposure": _tx(
        "Sensitive file & directory exposure",
        "Exposition de fichiers et dossiers sensibles",
        "Checks for exposed WordPress files that leak configuration, "
        "credentials or debug information, or enable a site takeover.",
        "Recherche les fichiers WordPress exposés qui divulguent la "
        "configuration, des identifiants ou des informations de débogage, ou "
        "qui permettent une prise de contrôle du site."),
    "fingerprint": _tx(
        "WordPress fingerprint (plugins/themes/core)",
        "Empreinte WordPress (plugins/thèmes/core)",
        "Lists installed components and their versions, from the home page "
        "and the internal pages already visited.",
        "Énumère les composants installés et leurs versions, depuis l'accueil "
        "et les pages internes déjà visitées."),
    "forms_upload": _tx(
        "Forms & upload",
        "Formulaires & Upload",
        "Detects weaknesses of forms (login, comment, search, registration, "
        "lost password) and of upload endpoints (admin-ajax, REST API, "
        "plugins).",
        "Détection des vulnérabilités liées aux formulaires (login, "
        "commentaire, recherche, inscription, mot de passe perdu) et aux "
        "endpoints d'upload (admin-ajax, REST API, plugins)."),
    "high_risk_plugins": _tx(
        "Plugins with a notable attack surface",
        "Extensions à forte surface d'attaque",
        "Reports commonly targeted plugins (page builders, e-commerce, form "
        "handlers, backup and migration tools). Informational only: matching "
        "against known vulnerabilities is done by vulnerability_scan.",
        "Signale les extensions souvent ciblées (constructeurs de pages, "
        "e-commerce, formulaires, sauvegarde et migration). Purement "
        "informatif : la comparaison aux vulnérabilités connues relève de "
        "vulnerability_scan."),
    "malware_detection": _tx(
        "Malware & code injection detection",
        "Détection de malware et d'injection de code",
        "Scans for hidden iframes, suspicious JavaScript, SEO spam keywords, "
        "backlink injection, cryptominers, .htaccess abuse, base64 or backdoor "
        "patterns, webshell file names and malicious PHP in uploads.",
        "Recherche les iframes cachées, le JavaScript suspect, les mots-clés "
        "de spam SEO, l'injection de liens, les cryptomineurs, les abus de "
        ".htaccess, les motifs base64 ou de backdoor, les noms de webshells et "
        "le PHP malveillant dans les téléversements."),
    "multisite": _tx(
        "WordPress Multisite security audit",
        "Audit de sécurité WordPress Multisite",
        "Detects a Multisite network and, if so, checks multisite-specific "
        "issues: user enumeration, cross-site contamination, signup settings, "
        "upload limits, network admin exposure, super admin targeting and "
        "archived site exposure.",
        "Détecte un réseau Multisite et, le cas échéant, vérifie ses points "
        "propres : énumération des utilisateurs, contamination entre sites, "
        "réglages d'inscription, limites de téléversement, exposition de "
        "l'administration du réseau, ciblage du super administrateur et sites "
        "archivés exposés."),
    "nulled_plugins": _tx(
        "Nulled plugins & themes detection",
        "Détection de Plugins & Thèmes Nullés",
        "Looks for nulled (pirated) plugins and themes installed on the site. "
        "A nulled plugin almost certainly contains a backdoor, a critical "
        "security risk for the site.",
        "Recherche les plugins et thèmes nullés/piratés installés sur le site. "
        "Un plugin nullé contient quasi-certainement une backdoor, ce qui "
        "représente un risque de sécurité critique pour le site."),
    "php_runtime": _tx(
        "PHP runtime (supported branch, displayed errors)",
        "Socle PHP (branche supportée, erreurs affichées)",
        "Compares the PHP version published by the X-Powered-By header with "
        "php.net's support cycle, and looks for PHP errors displayed in pages "
        "already read by the audit (display_errors on, disclosed paths).",
        "Compare la version de PHP publiée par l'en-tête X-Powered-By au "
        "cycle de support de php.net, et cherche des erreurs PHP affichées "
        "dans les pages déjà lues par l'audit (display_errors actif, chemins "
        "divulgués)."),
    "plugin_status": _tx(
        "Closed, abandoned or tooling plugins and themes (wordpress.org)",
        "Extensions et thèmes fermés, abandonnés ou d'outillage (wordpress.org)",
        "Reports detected plugins and themes closed on wordpress.org or not "
        "updated for more than 2 years, themes missing from the directory, "
        "and maintenance tooling to remove from production.",
        "Signale les extensions et thèmes détectés fermés sur wordpress.org ou "
        "sans mise à jour depuis plus de 2 ans, les thèmes absents du "
        "répertoire et l'outillage de maintenance à retirer de la production."),
    "rest_api": _tx(
        "WordPress REST API security audit",
        "Audit de sécurité de l'API REST WordPress",
        "Audits the REST API: namespace and user enumeration, exposure of "
        "posts, pages and media, plugin endpoints, SSRF vectors, CORS "
        "misconfiguration, rest_route bypass, search leakage, application "
        "passwords, Site Health disclosure and JSONP callback XSS.",
        "Audite l'API REST : énumération des namespaces et des utilisateurs, "
        "exposition des articles, pages et médias, endpoints d'extensions, "
        "vecteurs SSRF, CORS mal configuré, contournement par rest_route, "
        "fuite par la recherche, mots de passe applicatifs, divulgation de "
        "Site Health et XSS par rappel JSONP."),
    "rest_batch": _tx(
        "REST batch API (wp2shell / CVE-2026-63030)",
        "API REST batch (wp2shell / CVE-2026-63030)",
        "Detects exposure to the wp2shell pre-authentication RCE: REST batch "
        "controller reachable without authentication, cross-checked with the "
        "detected WordPress core version.",
        "Détecte l'exposition à la RCE pré-authentification wp2shell : "
        "présence du contrôleur REST batch joignable sans authentification, "
        "recoupée avec la version du cœur WordPress détectée."),
    "ssrf_endpoints": _tx(
        "Pre-auth SSRF through REST endpoints (plugin routes + core wontfix)",
        "SSRF pré-auth via endpoints REST (routes plugins + cœur wontfix)",
        "Spots in the REST index the plugin namespaces and routes known to "
        "pass a user URL to wp_remote_get without an allowlist (pre-auth "
        "SSRF), and recalls the core wontfix condition of "
        "wp_http_validate_url() (DNS rebinding). Passive detection only: no "
        "URL is submitted to the target.",
        "Repère dans l'index REST les namespaces/routes de plugins connus pour "
        "passer une URL utilisateur à wp_remote_get sans allowlist (SSRF "
        "pré-auth), et rappelle la condition cœur wontfix "
        "wp_http_validate_url() (DNS rebinding). Détection passive uniquement "
        ": aucune URL n'est soumise à la cible."),
    "visit_profiles": _tx(
        "Visit profiles (conditional injections)",
        "Profils de visite (injections conditionnelles)",
        "Requests the home page and up to two linked internal pages under "
        "several profiles (click from Google, mobile, other language, direct "
        "visit, fake login cookie, second visit, Googlebot) and compares what "
        "each variant loads: an injection served only to some visitors shows "
        "in the gap.",
        "Demande l'accueil et jusqu'à deux pages internes sous plusieurs "
        "profils (clic depuis Google, mobile, autre langue, visite directe, "
        "faux cookie de connexion, seconde visite, Googlebot) et compare ce "
        "que chaque variante charge : une injection servie seulement à "
        "certains visiteurs se voit dans l'écart."),
    "vulnerability_scan": _tx(
        "Known vulnerabilities (plugin/theme/core CVEs)",
        "Vulnérabilités connues (CVE plugins/thèmes/core)",
        "Matches the detected components against wpvulnerability.net.",
        "Matche les composants détectés contre wpvulnerability.net."),
    "wp_features": _tx(
        "WordPress features security audit",
        "Audit de sécurité des fonctions WordPress",
        "Checks WordPress features (XML-RPC, WP-Cron, oEmbed, Application "
        "Passwords, Site Health, Block Directory, Trackback, Comments, Link "
        "Manager) for security misconfigurations.",
        "Vérifie la configuration de sécurité des fonctions WordPress "
        "(XML-RPC, WP-Cron, oEmbed, mots de passe applicatifs, Site Health, "
        "Block Directory, Trackback, commentaires, gestionnaire de liens)."),
    "cookies_sessions": _tx(
        "WordPress cookie & session security",
        "Sécurité des cookies et des sessions WordPress",
        "Analyses authentication cookies: Secure, HttpOnly and SameSite flags, "
        "session fixation resistance, test cookie exposure, cookie domain "
        "scope, remember-me lifetime, application passwords and duplicate "
        "auth cookies.",
        "Analyse les cookies d'authentification : attributs Secure, HttpOnly "
        "et SameSite, résistance à la fixation de session, cookie de test "
        "exposé, portée du domaine, durée du « se souvenir de moi », mots de "
        "passe applicatifs et cookies d'authentification en double."),
    "ssl_tls": _tx(
        "SSL/TLS configuration audit",
        "Audit de la configuration SSL/TLS",
        "Checks certificate validity, protocol versions, cipher suites, HSTS, "
        "mixed content, OCSP stapling and HTTP/2 support.",
        "Vérifie la validité du certificat, les versions de protocole, les "
        "suites de chiffrement, HSTS, le contenu mixte, l'agrafage OCSP et la "
        "prise en charge de HTTP/2."),
    "third_party_scripts": _tx(
        "Third-party scripts & integrations",
        "Scripts tiers et intégrations",
        "Analyses every external script loaded by the site: supply-chain "
        "risks, compromised CDNs, crypto miners, missing Subresource "
        "Integrity, mixed content, exfiltration patterns, excessive browser "
        "API privileges and suspicious domains.",
        "Analyse chaque script externe chargé par le site : risques de chaîne "
        "d'approvisionnement, CDN compromis, cryptomineurs, Subresource "
        "Integrity absente, contenu mixte, motifs d'exfiltration, privilèges "
        "excessifs d'API du navigateur et domaines suspects."),
    "webhook_exposure": _tx(
        "Exposed webhook receiver endpoints",
        "Exposition d'endpoints récepteurs de webhooks",
        "Passively detects exposed webhook receiver endpoints (receiver-like "
        "REST routes, legacy WooCommerce ?wc-api= surface) and recalls that "
        "signature or HMAC validation must be audited in the code (not "
        "verifiable remotely).",
        "Détecte passivement (lecture seule) la présence d'endpoints "
        "récepteurs de webhooks exposés, routes REST au motif récepteur et "
        "surface héritée WooCommerce ?wc-api=, et rappelle que la validation "
        "de signature/HMAC doit être auditée côté code (non vérifiable à "
        "distance)."),
    "cache_security": _tx(
        "Cache plugin security",
        "Sécurité des extensions de cache",
        "Detects cache plugins, exposed cache or configuration files, unsafe "
        "cache headers, cached sensitive pages and CDN cache "
        "misconfigurations (passive only).",
        "Détecte les extensions de cache, les fichiers de cache ou de "
        "configuration exposés, les en-têtes de cache risqués, les pages "
        "sensibles mises en cache et les erreurs de cache du CDN (passif "
        "seulement)."),
    "security_headers": _tx(
        "Security headers audit",
        "Audit des en-têtes de sécurité",
        "Checks HTTP security headers: HSTS, CSP, X-Frame-Options, "
        "X-Content-Type-Options, Referrer-Policy, Permissions-Policy and "
        "X-XSS-Protection.",
        "Vérifie les en-têtes HTTP de sécurité : HSTS, CSP, X-Frame-Options, "
        "X-Content-Type-Options, Referrer-Policy, Permissions-Policy et "
        "X-XSS-Protection."),
    "server_security": _tx(
        "Server security configuration audit",
        "Audit de la configuration de sécurité du serveur",
        "Checks web server fingerprinting, version disclosure, directory "
        "listing, allowed HTTP methods, WAF or ModSecurity, HTTP/2, PHP "
        "detection and compression-related information leakage.",
        "Vérifie l'empreinte du serveur web, la divulgation de version, le "
        "listage des répertoires, les méthodes HTTP permises, le WAF ou "
        "ModSecurity, HTTP/2, la détection de PHP et les fuites liées à la "
        "compression."),
    "takeover": _tx(
        "Subdomain / subresource takeover (dangling DNS)",
        "Prise de contrôle de sous-domaine ou de ressource (DNS orphelin)",
        "Detects possible takeovers of a (sub)domain or an external resource: "
        "DNS record pointing to a deprovisioned, claimable third-party "
        "service, confirmed by a response fingerprint. Non-destructive: "
        "standard DNS resolution and read-only GET. Opt-in extended mode: "
        "subdomain enumeration through Certificate Transparency.",
        "Détecte les prises de contrôle possibles d'un (sous-)domaine ou "
        "d'une ressource externe : enregistrement DNS pointant vers un "
        "service tiers déprovisionné/réclamable, confirmé par une empreinte "
        "de réponse. Non destructif : résolution DNS standard + GET en "
        "lecture seule. Mode étendu opt-in : énumération des sous-domaines "
        "via Certificate Transparency."),
    "waf_cdn": _tx(
        "WAF / CDN detection",
        "Détection du WAF et du CDN",
        "Detects the Web Application Firewall and/or Content Delivery Network "
        "protecting the site: vendor headers, challenge pages, rate limiting "
        "and response anomalies.",
        "Détecte le pare-feu applicatif (WAF) et/ou le réseau de diffusion "
        "(CDN) qui protège le site : en-têtes des fournisseurs, pages de "
        "défi, limitation de débit et anomalies de réponse."),
}


# ── Interface messages ─────────────────────────────────────────────────────

def _m(en: str, fr: str) -> dict:
    return {"en": en, "fr": fr}


MESSAGES = {
    # Severities (labels shown to humans; identifiers stay CRITICAL, HIGH...)
    "sev.CRITICAL": _m("Critical", "Critique"),
    "sev.HIGH": _m("High", "Élevée"),
    "sev.MEDIUM": _m("Medium", "Moyenne"),
    "sev.LOW": _m("Low", "Faible"),
    "sev.INFO": _m("Info", "Info"),
    "sevs.CRITICAL": _m("Critical", "Critiques"),
    "sevs.HIGH": _m("High", "Élevées"),
    "sevs.MEDIUM": _m("Medium", "Moyennes"),
    "sevs.LOW": _m("Low", "Faibles"),

    # Priorities (list command)
    "priority.1": _m("intrusion and takeover", "intrusion et prise de contrôle"),
    "priority.2": _m("user and sensitive information",
                     "informations utilisateurs et sensibles"),
    "priority.3": _m("configuration and hardening", "configuration et durcissement"),

    # Statuses (scanner/status.py)
    "status.ok": _m("Check performed", "Contrôle réalisé"),
    "status.error": _m("Check not performed (error)", "Contrôle non réalisé (erreur)"),
    "status.skipped": _m(
        "Not performed: requires --authorized (search for unlinked paths)",
        "Non réalisé : nécessite --authorized (recherche de chemins non liés)"),
    "status.skipped_render": _m(
        "Not performed: requires --render (optional Chromium rendering pass)",
        "Non réalisé : nécessite --render (passe de rendu Chromium, facultative)"),
    "status.skipped_blocked": _m(
        "Not performed: audit stopped, the site blocks the audit's address ({reason})",
        "Non réalisé : audit interrompu, le site bloque l'adresse de l'audit ({reason})"),
    "status.audit_complete": _m("Audit complete", "Audit complet"),
    "status.incomplete_none": _m("Incomplete audit: no check was run.",
                                 "Audit incomplet : aucun contrôle exécuté."),
    "status.incomplete_errors": _m(
        "Incomplete audit: {count} check(s) not performed (error or unreachable target).",
        "Audit incomplet : {count} contrôle(s) non réalisé(s) (erreur ou cible injoignable)."),

    # Access levels (scanner/access_tiers.py)
    "access.authorized_warning": _m(
        "--authorized mode on: reserved for auditing a site whose owner gave "
        "written permission. The search for unlinked paths (level 2) is on; "
        "the scanner stays read-only.",
        "Mode --authorized actif : réservé à l'audit d'un site dont le "
        "propriétaire a donné son autorisation écrite. La recherche de "
        "chemins non liés (niveau 2) est activée ; le scanner reste en "
        "lecture seule."),
    "access.level_default": _m(
        "Levels 0 and 1: home page, resources it references and standard "
        "public WordPress entry points. Search for unlinked paths not "
        "performed (level 2, --authorized option).",
        "Niveaux 0 et 1 : page d'accueil, ressources qu'elle référence et "
        "points d'entrée publics standard de WordPress. Recherche de chemins "
        "non liés non réalisée (niveau 2, option --authorized)."),
    "access.level_authorized": _m(
        "Levels 0, 1 and 2 (--authorized): on top of public entry points, "
        "read-only search for unlinked paths, with the site owner's written "
        "permission.",
        "Niveaux 0, 1 et 2 (--authorized) : en plus des points d'entrée "
        "publics, recherche de chemins non liés, en lecture seule, sur "
        "autorisation écrite du propriétaire du site."),

    # Engine-made results
    "engine.unreachable": _m(
        "Target unreachable, audit stopped ({error}).",
        "Cible injoignable, audit interrompu ({error})."),
    "engine.blocked": _m(
        "Audit stopped: the site blocks the audit's address ({reason}). No "
        "further request was sent to it.",
        "Audit interrompu : le site bloque l'adresse de l'audit ({reason}). "
        "Aucune autre requête n'est partie vers lui."),
    "engine.blocked_evidence": _m(
        "Last requested URL: {url}. Wait until the block is lifted before "
        "running again, with a longer delay (--delay).",
        "Dernière URL demandée : {url}. Attendre la levée du blocage avant de "
        "relancer, avec un délai plus long (--delay)."),
    "engine.lost": _m(
        "Partial result: {count} request(s) of this check got no response "
        "(connection reset or timeout, after one retry)",
        "Résultat partiel : {count} requête(s) de ce contrôle sans réponse "
        "(coupure de connexion ou délai dépassé, après une nouvelle tentative)"),
    "engine.lost_evidence": _m(
        "A missing finding on these requests proves nothing. Run the check "
        "again with a longer delay (--delay) to complete it.",
        "Un constat absent sur ces requêtes ne prouve rien. Relancer le "
        "contrôle avec un délai plus long (--delay) pour le compléter."),
    "engine.tier2_violation": _m("level 2 request without --authorized",
                                 "requête de niveau 2 sans --authorized"),
    "engine.forbidden": _m("request forbidden at every access level",
                           "requête interdite à tout niveau d'accès"),
    "engine.exception": _m("Error while running: {error}",
                           "Erreur lors de l'exécution : {error}"),

    # Data freshness (vulndb/freshness.py)
    "fresh.cve_none": _m("{source}: no record consulted",
                         "{source} : aucune fiche consultée"),
    "fresh.cve_not_run": _m(
        "{source}: not consulted (vulnerability_scan check not run)",
        "{source} : non consulté (contrôle vulnerability_scan non exécuté)"),
    "fresh.cve_nodate": _m(
        "{source}: {count} record(s) consulted, cache date unknown",
        "{source} : {count} fiche(s) consultée(s), date de mise en cache inconnue"),
    "fresh.cve_on": _m("{source}: {count} record(s) cached on {day}",
                       "{source} : {count} fiche(s) mise(s) en cache le {day}"),
    "fresh.cve_between": _m(
        "{source}: {count} record(s) cached between {first} and {last}",
        "{source} : {count} fiche(s) mise(s) en cache entre le {first} et le {last}"),
    "fresh.cve_stale": _m(", {count} of them stale (network unavailable)",
                          ", dont {count} périmée(s) (réseau indisponible)"),
    "fresh.cve_missing": _m(
        "; {count} component(s) without a record (network and cache unavailable)",
        " ; {count} composant(s) sans fiche (réseau et cache indisponibles)"),
    "fresh.epss_absent": _m(
        "EPSS missing: exploitation probability not taken into account "
        "(refresh-epss command to download it)",
        "EPSS absent : probabilité d'exploitation non prise en compte "
        "(commande refresh-epss pour la télécharger)"),
    "fresh.epss_not_used": _m(
        "EPSS not consulted: no versioned component to match",
        "EPSS non consulté : aucun composant versionné à apparier"),
    "fresh.epss_nodate": _m("EPSS snapshot present, date unknown",
                            "Snapshot EPSS présent, date inconnue"),
    "fresh.epss_on": _m("EPSS snapshot of {day} (age: {age} days)",
                        "Snapshot EPSS du {day} (âge : {age} jours)"),
    "fresh.kev_absent": _m("KEV missing: run refresh-kev",
                           "KEV absent : lancer refresh-kev"),
    "fresh.kev_not_used": _m(
        "KEV not consulted: no versioned component to match",
        "KEV non consulté : aucun composant versionné à apparier"),
    "fresh.kev_nodate": _m("CISA KEV catalog present, date unknown",
                           "Catalogue CISA KEV présent, date inconnue"),
    "fresh.kev_on": _m("CISA KEV catalog of {day} (age: {age} days{version})",
                       "Catalogue CISA KEV du {day} (âge : {age} jours{version})"),
    "fresh.kev_version": _m(", version {version}", ", version {version}"),

    # Common report labels
    "report.tool_tagline": _m("passive, read-only WordPress security audit",
                              "audit de sécurité WordPress passif et en lecture seule"),
    "report.saved": _m("Report saved: {path}", "Rapport sauvegardé : {path}"),
    "report.to_verify": _m("to verify", "à vérifier"),
    "report.no_absence_proof": _m(
        "A missing finding is not proof that no flaw exists.",
        "L'absence de constat ne vaut pas preuve d'absence de faille."),

    # Opportunistic bot exposure (reporters/impact.py)
    "opp.title": _m("Opportunistic bot exposure",
                    "Exposition aux bots opportunistes"),
    "opp.lead": _m(
        "What mass scanners probe on thousands of WordPress sites to find "
        "known flaws, steal credentials or take control. {count} signal(s) "
        "on this site, grouped by attack vector.",
        "Ce que les scanners de masse sondent sur des milliers de sites "
        "WordPress pour trouver une faille connue, voler des identifiants ou "
        "prendre le contrôle. {count} signal(s) sur ce site, groupés par "
        "vecteur d'attaque."),
    "opp.none": _m(
        "No signal targeted by opportunistic bots was found on the checks "
        "performed.",
        "Aucun signal ciblé par les bots opportunistes sur les contrôles "
        "réalisés."),

    # Terminal report
    "term.warning": _m("WARNING", "AVERTISSEMENT"),
    "term.header": _m("wp_security_ForSure: WordPress security audit",
                      "wp_security_ForSure : audit de sécurité WordPress"),
    "term.target": _m("Target:", "Cible :"),
    "term.checks_run": _m("Checks run:", "Checks exécutés :"),
    "term.access_level": _m("Access level:", "Niveau d'accès :"),
    "term.report_title": _m("AUDIT REPORT", "RAPPORT D'AUDIT"),
    "term.summary": _m("Summary:", "Résumé :"),
    "term.checks_ok": _m("{count} checks OK", "{count} checks OK"),
    "term.potential_vulns": _m("{count} potential vulnerabilities",
                               "{count} vulnérabilités potentielles"),
    "term.criticals": _m("{count} critical", "{count} critiques"),
    "term.highs": _m("{count} high", "{count} hautes"),
    "term.errors": _m("{count} check(s) not performed (error)",
                      "{count} contrôle(s) non réalisé(s) (erreur)"),
    "term.skipped": _m("{count} check(s) not performed: not requested (--authorized or --render)",
                       "{count} contrôle(s) non réalisé(s) : non demandé(s) (--authorized ou --render)"),
    "term.surface_title": _m(
        "Exposure surface (proven access): what an attacker can reach",
        "Surface d'exposition (accès prouvés) : ce qu'un attaquant peut atteindre"),
    "term.indicator": _m("Indicator:", "Indice :"),
    "term.not_performed": _m("[NOT PERFORMED]", "[NON RÉALISÉ]"),
    "term.error_tag": _m("[ERROR]", "[ERREUR]"),
    "term.recap_title": _m("Summary by severity", "Récapitulatif par sévérité"),
    "term.recap_severity": _m("Severity", "Sévérité"),
    "term.recap_count": _m("Count", "Nombre"),
    "term.cve_data": _m("CVE data: {label}", "Données CVE : {label}"),

    # HTML report
    "html.title": _m("WordPress security audit report: {target}",
                     "Rapport d'audit de sécurité WordPress : {target}"),
    "html.subtitle": _m("WordPress security audit report",
                        "Rapport d'audit de sécurité WordPress"),
    "html.target": _m("Target", "Cible"),
    "html.footer": _m(
        "Generated by wp_security_ForSure, passive and read-only WordPress "
        "security audit. \"To verify\" = heuristic detection that needs "
        "manual validation.",
        "Généré par wp_security_ForSure, audit de sécurité WordPress passif "
        "et en lecture seule. \u00ab À vérifier \u00bb = détection heuristique "
        "nécessitant une validation manuelle."),
    "html.annex": _m("Appendix", "Annexe"),
    "html.urgent": _m("Urgent", "Urgence"),
    "html.for_exec": _m("For decision makers", "Pour le dirigeant"),
    "html.verdict": _m("Verdict", "Verdict"),
    "html.risk_level": _m("Risk level: {level}", "Niveau de risque : {level}"),
    "html.level_critical": _m("Critical", "Critique"),
    "html.level_high": _m("High", "Élevé"),
    "html.level_moderate": _m("Moderate", "Modéré"),
    "html.level_unknown": _m("Not established (incomplete audit)",
                             "Non établi (audit incomplet)"),
    "html.level_ok": _m("Under control", "Maîtrisé"),
    "html.meaning": _m("In practice, an attacker could reach {what}.",
                       "Concrètement, un attaquant pourrait accéder à {what}."),
    "html.meaning_none": _m(
        "No attacker access could be proven on the external perimeter "
        "(points to confirm are listed below).",
        "Aucun accès attaquant n'a pu être prouvé sur le périmètre externe "
        "(des points à confirmer figurent plus bas)."),
    "html.lead_crit": _m(
        "{count} confirmed critical flaw(s), exploitable remotely without "
        "credentials. {meaning} The fix is targeted and fast, no rebuild "
        "needed.",
        "{count} faille(s) critique(s) confirmée(s), exploitable(s) à "
        "distance sans identifiants. {meaning} La correction est ciblée et "
        "rapide, aucune refonte nécessaire."),
    "html.lead_high": _m(
        "{count} confirmed high-severity finding(s). {meaning} Fix quickly, "
        "no emergency shutdown needed.",
        "{count} constat(s) de gravité élevée confirmé(s). {meaning} À "
        "corriger rapidement, sans urgence de rupture."),
    "html.lead_medium": _m(
        "No critical flaw. Hardening is recommended to reduce the attack "
        "surface. {meaning}",
        "Aucune faille critique. Des durcissements sont recommandés pour "
        "réduire la surface d'attaque. {meaning}"),
    "html.lead_incomplete": _m(
        "No finding on the checks performed, but the audit is incomplete: a "
        "missing finding does not prove the absence of flaws. Run the audit "
        "again once the cause of the errors is fixed.",
        "Aucun constat sur les contrôles réalisés, mais l'audit est "
        "incomplet : l'absence de constat ne prouve pas l'absence de faille. "
        "Relancer l'audit une fois la cause des erreurs corrigée."),
    "html.lead_ok": _m("No major problem found on the external perimeter. {meaning}",
                       "Aucun problème majeur détecté sur le périmètre externe. {meaning}"),
    "html.lead_incomplete_tail": _m(
        " Incomplete audit: other flaws may exist on the checks not performed.",
        " Audit incomplet : d'autres failles peuvent exister sur les "
        "contrôles non réalisés."),
    "html.skipped_card": _m("{count} check(s) not performed, neither failure nor compliance:",
                            "{count} contrôle(s) non réalisé(s), ni échec ni conformité :"),
    "html.stat_errors": _m("Not performed (error)", "Non réalisés (erreur)"),
    "html.stat_ok": _m("Checks OK", "Contrôles OK"),
    "html.priority": _m("Fix first:", "À traiter en priorité :"),
    "html.attacker_view": _m("Attacker view", "Vue attaquant"),
    "html.surface_title": _m("Exposure surface, what an attacker can reach",
                             "Surface d'exposition, ce qu'un attaquant peut atteindre"),
    "html.surface_title_short": _m("Exposure surface", "Surface d'exposition"),
    "html.surface_intro": _m(
        "<strong>Proven</strong> access (confirmed findings), from most to "
        "least severe. Heuristic detections marked \"to verify\" are not "
        "listed here.",
        "Accès <strong>prouvés</strong> (constats confirmés), classés du plus "
        "grave au moindre. Les détections heuristiques \u00ab à vérifier \u00bb ne "
        "figurent pas ici."),
    "html.surface_none": _m(
        "No <strong>proven</strong> attacker access was obtained on the "
        "external perimeter (no confirmed finding above INFO).",
        "Aucun accès attaquant <strong>prouvé</strong> n'a été obtenu sur le "
        "périmètre externe (aucun constat confirmé de sévérité non-INFO)."),
    "html.surface_context": _m(
        "For context: on a vulnerable site, an attacker would typically "
        "harvest the account list and staff emails, the database credentials "
        "(exposed configuration file) or the content of backups. "
        "<strong>On your site, none of these accesses could be "
        "obtained</strong>; see the points of attention and detections to "
        "verify below.",
        "Pour situer l'enjeu : sur un site vulnérable, un attaquant "
        "récolterait typiquement la liste des comptes et les emails du "
        "personnel, les identifiants de la base de données (fichier de "
        "configuration exposé) ou le contenu des sauvegardes. <strong>Sur "
        "votre site, aucun de ces accès n'a pu être obtenu</strong>, voir "
        "néanmoins les points d'attention et détections à vérifier plus bas."),
    "html.surface_incomplete": _m(
        "<strong>Incomplete audit:</strong> some checks could not be "
        "performed; this statement only covers the checks performed.",
        "<strong>Audit incomplet :</strong> des contrôles n'ont pas pu être "
        "réalisés ; ce constat ne vaut que pour les contrôles effectués."),
    "html.harvest": _m("What an attacker harvests", "Ce qu'un attaquant récolte"),
    "html.excerpt": _m("Actual excerpt", "Extrait réel"),
    "html.findings_eyebrow": _m("Findings", "Constats"),
    "html.findings_title": _m("Vulnerabilities & points of attention",
                              "Vulnérabilités & points d'attention"),
    "html.no_vuln_incomplete": _m(
        "No vulnerability found on the checks performed (incomplete audit).",
        "Aucune vulnérabilité détectée sur les contrôles réalisés (audit incomplet)."),
    "html.no_vuln": _m("No vulnerability found, only compliant checks and observations.",
                       "Aucune vulnérabilité détectée, seuls des contrôles conformes et des observations."),
    "html.data_access": _m("Data / access:", "Donnée / accès :"),
    "html.attack_path": _m("Attack path:", "Chemin d'attaque :"),
    "html.enables": _m("Then enables:", "Permet ensuite :"),
    "html.evidence": _m("Technical evidence", "Preuve technique"),
    "html.ok_eyebrow": _m("Checks OK", "Contrôles OK"),
    "html.ok_title": _m("Compliant checks & observations",
                        "Contrôles conformes & observations"),
    "html.ok_summary": _m(
        "{ok} check(s) without anomaly + {info} observation(s), click to expand",
        "{ok} contrôle(s) sans anomalie + {info} observation(s), cliquer pour dérouler"),
    "html.ok_list": _m("<strong>Compliant checks</strong> (no problem found):",
                       "<strong>Contrôles conformes</strong> (aucun problème détecté) :"),
    "html.info_list": _m("<strong>Informational observations</strong>:",
                         "<strong>Observations informatives</strong> :"),
    "html.method_title": _m("Methodology & scope", "Méthodologie & périmètre"),
    "html.method_target": _m("Audited target:", "Cible auditée :"),
    "html.method_scope": _m(
        "<strong>Scope:</strong> {count} check families: fingerprint "
        "(plugins/themes/core), known vulnerabilities (CVE), server "
        "configuration and HTTP headers, file exposure, REST API / XML-RPC, "
        "authentication, TLS/SSL, cache and third-party scripts.",
        "<strong>Périmètre :</strong> {count} familles de contrôles : "
        "empreinte (plugins/thèmes/core), vulnérabilités connues (CVE), "
        "configuration serveur & en-têtes HTTP, exposition de fichiers, REST "
        "API / XML-RPC, authentification, TLS/SSL, cache et scripts tiers."),
    "html.method_mode": _m(
        "<strong>Mode:</strong> <em>passive and read-only</em> audit: no "
        "write and no change on the target.",
        "<strong>Mode :</strong> audit <em>passif et en lecture seule</em> : "
        "aucune écriture ni modification de la cible."),
    "html.method_access": _m("Access level:", "Niveau d'accès :"),
    "html.method_sources": _m("Vulnerability data:", "Données de vulnérabilités :"),
    "html.method_reading": _m(
        "<strong>How to read:</strong> each finding carries a "
        "<strong>severity</strong> (Critical to Low), a <strong>business "
        "impact</strong> and, where relevant, its <strong>CWE</strong> "
        "category (standard flaw taxonomy). The <span class=\"to-verify\">to "
        "verify</span> mark flags a heuristic detection to confirm manually "
        "(as opposed to a deterministic finding).",
        "<strong>Lecture :</strong> chaque constat porte une "
        "<strong>sévérité</strong> (Critique → Basse), un <strong>impact "
        "métier</strong> et, le cas échéant, sa catégorie "
        "<strong>CWE</strong> (taxonomie standard des failles). La mention "
        "<span class=\"to-verify\">à vérifier</span> signale une détection "
        "heuristique à confirmer manuellement (par opposition à un constat "
        "déterministe)."),
    "html.method_limits": _m(
        "<strong>Scope &amp; limits:</strong> this audit is "
        "<em>external</em> (black box, no server access). It detects "
        "exposure, known vulnerabilities (CVE) and signs of compromise "
        "visible from outside. It does not replace a server-side "
        "<strong>file integrity</strong> check (WP-CLI: <code>wp core "
        "verify-checksums</code>, <code>wp plugin verify-checksums</code>), "
        "essential because recent malware injects itself into legitimate "
        "files. Both approaches are complementary.",
        "<strong>Périmètre &amp; limites :</strong> cet audit est "
        "<em>externe</em> (boîte noire, sans accès au serveur). Il détecte "
        "l'exposition, les vulnérabilités connues (CVE) et les signes de "
        "compromission observables du dehors. Il ne remplace pas un contrôle "
        "d'<strong>intégrité des fichiers</strong> côté serveur (WP-CLI : "
        "<code>wp core verify-checksums</code>, <code>wp plugin "
        "verify-checksums</code>), indispensable car les malwares récents "
        "s'injectent dans des fichiers légitimes. Les deux approches sont "
        "complémentaires."),
    "html.bots_eyebrow": _m("Mass scanners", "Scanners de masse"),

    # SARIF
    "sarif.no_message": _m("Finding without message", "Constat sans message"),

    # Diff
    "diff.title": _m("Comparison of two audit reports", "Comparaison de deux rapports d'audit"),
    "diff.old": _m("Before:", "Avant :"),
    "diff.new": _m("After:", "Après :"),
    "diff.added": _m("New findings ({count})", "Nouveaux constats ({count})"),
    "diff.resolved": _m("Resolved findings ({count})", "Constats disparus ({count})"),
    "diff.changed": _m("Changed findings ({count})", "Constats modifiés ({count})"),
    "diff.none": _m("No difference between the two reports.",
                    "Aucune différence entre les deux rapports."),
    "diff.regression": _m(
        "Regression: {count} confirmed CRITICAL finding(s) added or worsened.",
        "Régression : {count} constat(s) CRITICAL confirmé(s) ajouté(s) ou aggravé(s)."),
    "diff.no_regression": _m("No confirmed critical regression.",
                             "Aucune régression critique confirmée."),
    "diff.unchanged": _m("{count} finding(s) unchanged.", "{count} constat(s) inchangé(s)."),
    "diff.err_unreadable": _m("cannot read {path}: {error}",
                              "lecture impossible de {path} : {error}"),
    "diff.err_invalid": _m(
        "{path} is not a wp-security-forsure JSON report (\"results\" list missing)",
        "{path} n'est pas un rapport JSON de wp-security-forsure (liste « results » absente)"),
    "diff.err_args": _m(
        "diff expects two JSON reports: wp-security-forsure diff old.json new.json",
        "diff attend deux rapports JSON : wp-security-forsure diff ancien.json nouveau.json"),
    "diff.err_format": _m("diff: --format must be terminal or json",
                          "diff : --format doit valoir terminal ou json"),

    # CLI
    "cli.description": _m(
        "wp_security_ForSure: passive, read-only WordPress security audit",
        "wp_security_ForSure : audit de sécurité WordPress passif et en lecture seule"),
    "cli.epilog": _m(
        "Exit codes:\n"
        "  0  complete audit, no confirmed CRITICAL finding\n"
        "     (diff: no confirmed critical regression)\n"
        "  1  at least one confirmed CRITICAL finding (wins over code 3)\n"
        "     (diff: a confirmed CRITICAL finding added or worsened)\n"
        "  2  usage error: invalid argument, unknown check, unreadable\n"
        "     configuration or report\n"
        "  3  incomplete audit: unreachable target or at least one check in\n"
        "     error; refresh-kev: download failed (existing snapshot kept)\n"
        "\n"
        "Report format: --format, otherwise deduced from the --output extension\n"
        "(.html, .json, .sarif; any other extension: terminal report text).\n"
        "Language: --lang en|fr (default en, or the lang key of the configuration).\n"
        "CVE cache, EPSS snapshot, CISA KEV catalog and wordpress.org cache: user\n"
        "cache directory, can be changed with the WP_SECURITY_FORSURE_CACHE_DIR\n"
        "environment variable.\n"
        "\n"
        "Compare two JSON reports:\n"
        "  wp-security-forsure diff old.json new.json [--format terminal|json]",
        "Codes de sortie :\n"
        "  0  audit complet, aucun constat CRITICAL confirmé\n"
        "     (diff : aucune régression critique confirmée)\n"
        "  1  au moins un constat CRITICAL confirmé (l'emporte sur le code 3)\n"
        "     (diff : un constat CRITICAL confirmé ajouté ou aggravé)\n"
        "  2  erreur d'usage : argument invalide, check inconnu, configuration\n"
        "     ou rapport illisible\n"
        "  3  audit incomplet : cible injoignable ou au moins un contrôle en\n"
        "     erreur ; refresh-kev : téléchargement impossible (instantané\n"
        "     existant conservé)\n"
        "\n"
        "Format du rapport : --format, sinon déduit de l'extension de --output\n"
        "(.html, .json, .sarif ; toute autre extension : texte du rapport terminal).\n"
        "Langue : --lang en|fr (défaut en, ou clé lang de la configuration).\n"
        "Cache CVE, snapshot EPSS, catalogue CISA KEV et cache wordpress.org :\n"
        "dossier de cache utilisateur, modifiable par la variable d'environnement\n"
        "WP_SECURITY_FORSURE_CACHE_DIR.\n"
        "\n"
        "Comparer deux rapports JSON :\n"
        "  wp-security-forsure diff ancien.json nouveau.json [--format terminal|json]"),
    "cli.help.action": _m("Action to run", "Action à exécuter"),
    "cli.help.target": _m(
        "Target URL (e.g. https://example.com); for diff: the old JSON report",
        "URL cible (ex : https://cible.com) ; pour diff : l'ancien rapport JSON"),
    "cli.help.target2": _m("diff: the new JSON report", "diff : le nouveau rapport JSON"),
    "cli.help.checks": _m(
        "Specific checks, comma-separated (names given by the list command)",
        "Checks spécifiques, séparés par des virgules (noms donnés par la commande list)"),
    "cli.help.output": _m("Output file (report)", "Fichier de sortie (rapport)"),
    "cli.help.format": _m(
        "Output format (default: deduced from the --output extension, otherwise terminal)",
        "Format de sortie (par défaut : déduit de l'extension de --output, sinon terminal)"),
    "cli.help.timeout": _m("HTTP timeout (seconds)", "Timeout HTTP (secondes)"),
    "cli.help.delay": _m(
        "Delay between two requests to the audited site (default: request_delay "
        "of the configuration, 1 s; at least 2 s for guessed paths). Increase it "
        "on shared hosting.",
        "Délai entre deux requêtes vers le site audité (défaut : request_delay "
        "de la configuration, 1 s ; 2 s au moins pour les chemins devinés). "
        "Augmenter sur un hébergement mutualisé."),
    "cli.help.config": _m("Path to a custom configuration", "Chemin vers config personnalisée"),
    "cli.help.authorized": _m(
        "Reserved for auditing a site whose owner gave written permission. "
        "Turns on the search for unlinked paths (level 2: backups, .env, .git/, "
        "directory listings, guessed plugin readme.txt...). The scanner stays "
        "read-only.",
        "Réservée à l'audit d'un site dont on a l'autorisation écrite du "
        "propriétaire. Active la recherche de chemins non liés (niveau 2 : "
        "sauvegardes, .env, .git/, listings de répertoires, readme.txt "
        "d'extensions devinés...). Le scanner reste en lecture seule."),
    "cli.help.render": _m(
        "Optional pass: runs the home page and one internal page in Chromium "
        "(sandbox on, read-only) to see ClickFix fake CAPTCHAs and EtherHiding "
        "loaders built by JavaScript. Requires pip install "
        "\"wp-security-forsure[render]\" and python -m playwright install "
        "chromium (or the Docker image). The site's JavaScript runs: use a "
        "disposable machine.",
        "Passe facultative : exécute l'accueil et une page interne dans "
        "Chromium (bac à sable actif, lecture seule) pour voir les faux "
        "CAPTCHA ClickFix et les chargeurs EtherHiding construits par "
        "JavaScript. Nécessite pip install \"wp-security-forsure[render]\" et "
        "python -m playwright install chromium (ou l'image Docker). Le "
        "JavaScript du site s'exécute : à lancer depuis une machine jetable."),
    "cli.help.clear": _m("vulncache: clear the cache", "vulncache : vider le cache"),
    "cli.help.info": _m("vulncache: show the cache state", "vulncache : afficher l'état du cache"),
    "cli.help.lang": _m("Report and interface language (default: en)",
                        "Langue des rapports et de l'interface (défaut : en)"),
    "cli.help.quiet": _m("Do not show progress on stderr",
                         "Ne pas afficher la progression sur stderr"),
    "cli.list.heading": _m("{count} checks available, by priority:",
                           "{count} checks disponibles, par priorité :"),
    "cli.list.priority": _m("Priority {prio}: {label}", "Priorité {prio} : {label}"),
    "cli.list.priority_bare": _m("Priority {prio}", "Priorité {prio}"),
    "cli.list.priority_none": _m("Priority not set", "Priorité non définie"),
    "cli.vulncache.cleared": _m("CVE cache cleared: {path}", "Cache CVE vidé : {path}"),
    "cli.vulncache.path": _m("CVE cache: {path}", "Cache CVE : {path}"),
    "cli.vulncache.entries": _m("Cached entries: {count}", "Entrées en cache : {count}"),
    "cli.vulncache.oldest": _m("Oldest record: {day}", "Fiche la plus ancienne : {day}"),
    "cli.epss.written": _m("EPSS snapshot written: {path}", "EPSS snapshot écrit : {path}"),
    "cli.kev.failed": _m(
        "Cannot download the CISA KEV catalog: {error}. Existing snapshot kept.",
        "Téléchargement du catalogue CISA KEV impossible : {error}. Instantané existant conservé."),
    "cli.kev.written": _m("CISA KEV catalog written: {path} ({count} entries{version})",
                          "Catalogue CISA KEV écrit : {path} ({count} entrées{version})"),
    "cli.err.target": _m("The target URL is required for the 'audit' action",
                         "L'URL cible est requise pour l'action 'audit'"),
    "cli.err.config_unreadable": _m("unreadable configuration ({path}): {error}",
                                    "configuration illisible ({path}) : {error}"),
    "cli.err.config_invalid": _m("invalid configuration ({path}): a YAML dictionary is expected",
                                 "configuration invalide ({path}) : un dictionnaire YAML est attendu"),
    "cli.err.extra": _m("unexpected argument: {value} (only diff takes two reports)",
                        "argument inattendu : {value} (seule l'action diff prend deux rapports)"),
    "cli.err.delay": _m("--delay: a positive or zero number of seconds is expected",
                        "--delay : un nombre de secondes positif ou nul est attendu"),
    "cli.err.no_checks": _m("--checks: no check name given (see the list command)",
                            "--checks : aucun nom de check fourni (voir la commande list)"),
    "cli.err.unknown_checks": _m("unknown check(s): {names} (see the list command for available names)",
                                 "check(s) inconnu(s) : {names} (voir la commande list pour les noms disponibles)"),
    "cli.progress.start": _m("[{index}/{total}] {name}...", "[{index}/{total}] {name}..."),
    "cli.progress.done": _m(
        "[{index}/{total}] {name}: {status} ({requests} request(s), {elapsed:.1f} s)",
        "[{index}/{total}] {name} : {status} ({requests} requête(s), {elapsed:.1f} s)"),
    "cli.progress.ok": _m("done", "terminé"),
    "cli.progress.error": _m("error", "erreur"),
    "cli.progress.skipped": _m("skipped", "non réalisé"),
}
