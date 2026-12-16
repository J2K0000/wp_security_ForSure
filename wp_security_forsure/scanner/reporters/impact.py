"""Couche IMPACT, traduit chaque constat en « accès attaquant ».

Objectif : passer d'une liste technique de findings à un narratif d'attaquant -
« voici à quelles données / quel accès un attaquant pourrait parvenir ». Deux
sorties :

  1) classify() + narrative() : par constat, sa CLASSE d'accès (du pire au
     moindre) et son narratif structuré (donnée exposée → chemin d'attaque →
     ce que ça permet ensuite) ;
  2) exposure_surface() : la synthèse « Surface d'exposition » en tête de
     rapport, qui ne retient QUE les accès PROUVÉS (confidence=confirmed,
     hors INFO) groupés par classe, le narratif solide et défendable.

  3) opportunistic_exposure() : le bloc « exposition aux bots opportunistes »,
     ce que les scanners de masse sondent sur des milliers de WordPress
     (CVE exploitées en masse, fuites d'identifiants, récolte de comptes,
     compromission déjà présente), groupé par vecteur.

La classification s'appuie d'abord sur le NOM DU CHECK (signal le plus fiable),
puis affine avec des mots-clés du message. Aucune modification des checks : tout
est dérivé au moment du rapport. Les textes sont bilingues (anglais par défaut,
paramètre ``lang``) ; les clés de classe (controle, secrets...) sont des
identifiants stables, indépendants de la langue.
"""

import re
from typing import List, Optional, Tuple

from ...i18n import DEFAULT_LANG, normalize_lang, t
from ..status import ok_results
from .guidance import is_compromise_indicator

# ── Classes d'accès attaquant, ordonnées du pire au moindre ──────────────────
_CLASS_EMOJI = {"controle": "🟥", "secrets": "🟧", "pii": "🟨", "prive": "🟦",
                "recon": "⬜"}
_CLASS_ORDER = list(_CLASS_EMOJI)
# (libellé, description courte de ce que l'attaquant obtient), par langue.
_CLASS_TEXT = {
    "fr": {
        "controle": ("Prise de contrôle",
                     "Exécution de code, compte administrateur ou shell, "
                     "l'attaquant contrôle le site."),
        "secrets": ("Identifiants & secrets",
                    "Mots de passe base de données, clés API, cookies de session, "
                    "accès direct ou rebond."),
        "pii": ("Données personnelles",
                "Emails, comptes, noms, ciblage, phishing et force brute des "
                "comptes réels."),
        "prive": ("Contenu privé / accès interne",
                  "Sauvegardes, dumps SQL, contenu en cache privé, pivot vers le "
                  "réseau interne."),
        "recon": ("Reconnaissance",
                  "Versions, chemins, composants et posture, prépare une attaque "
                  "ciblée."),
    },
    "en": {
        "controle": ("Takeover",
                     "Code execution, administrator account or shell: the attacker "
                     "controls the site."),
        "secrets": ("Credentials & secrets",
                    "Database passwords, API keys, session cookies: direct access "
                    "or pivot."),
        "pii": ("Personal data",
                "Emails, accounts, names: targeting, phishing and brute force of "
                "real accounts."),
        "prive": ("Private content / internal access",
                  "Backups, SQL dumps, private cached content, pivot to the "
                  "internal network."),
        "recon": ("Reconnaissance",
                  "Versions, paths, components and posture: prepares a targeted "
                  "attack."),
    },
}


def class_meta(key: str, lang=None) -> Tuple[str, str, str]:
    """(emoji, libellé, description) d'une classe d'accès."""
    texts = _CLASS_TEXT.get(normalize_lang(lang), _CLASS_TEXT[DEFAULT_LANG])
    label, blurb = texts[key]
    return _CLASS_EMOJI[key], label, blurb


# (clé, emoji, libellé, description) dans la langue par défaut (compatibilité).
ACCESS_CLASSES: List[Tuple[str, str, str, str]] = [
    (k, *class_meta(k)) for k in _CLASS_ORDER]
_CLASS_META = {k: class_meta(k) for k in _CLASS_ORDER}

# ── Classe par défaut selon le check (signal le plus fiable) ─────────────────
_CLASS_BY_CHECK = {
    "core_branch": "recon",
    "plugin_status": "recon",
    "rest_batch": "controle",
    "auth_bypass_state": "controle",
    "forms_upload": "controle",
    "nulled_plugins": "controle",
    "malware_detection": "controle",
    "cloaking_seo_spam": "controle",
    "visit_profiles": "controle",
    "client_injection": "controle",
    "browser_render": "controle",
    "takeover": "controle",
    "database_exposure": "secrets",
    "cookies_sessions": "secrets",
    "brute_force_login": "secrets",
    "rest_api": "recon",               # affiné : user-enum→pii, CORS→prive
    "wp_features": "recon",            # affiné : user-enum→pii, pingback→prive
    "ssrf_endpoints": "prive",
    "cache_security": "prive",
    "webhook_exposure": "prive",
    "file_exposure": "prive",          # affiné par message (secrets vs recon)
    "vulnerability_scan": "controle",  # affiné par sévérité en aval
    "third_party_scripts": "recon",    # affiné par message
    "security_headers": "recon",
    "ssl_tls": "recon",
    "email_auth": "pii",  # surface d'usurpation email / phishing
    "server_security": "recon",
    "php_runtime": "recon",
    "waf_cdn": "recon",
    "multisite": "recon",
    "fingerprint": "recon",
    "high_risk_plugins": "recon",  # présence d'un plugin à risque = surface ;
                                    # l'exploitabilité réelle passe par
                                    # vulnerability_scan (affinage message).
}

# ── Affinages par mots-clés du message (priment sur le défaut du check) ──────
# Premier motif qui matche → classe. Ordre = du plus spécifique au plus général.
_CLASS_REFINE: List[Tuple[Tuple[str, ...], str]] = [
    # 1) Prise de contrôle (RCE / admin / compromission / takeover).
    (("webshell", "backdoor", "malware", "nulled", "nullé", "wp2shell",
      "exploitable", "prise de contrôle", "takeover", "nxdomain", "dangling",
      "upload"), "controle"),
    # 2) Contenu privé / accès interne (SSRF, cache, CORS, sauvegardes).
    (("pingback", "ssrf", "cache deception", "logged-in", "cors",
      "access-control-allow-origin", "backup", "sauvegarde", "dump", ".sql"),
     "prive"),
    # 3) Identifiants & secrets (config/fichiers sensibles, jetons, cookies).
    (("wp-config", ".env", ".git", "debug.log", "db_password", "auth_key",
      "set-cookie", "application password", "phpmyadmin", "adminer"), "secrets"),
    # 4) Données personnelles (énumération de comptes réels).
    (("user enum", "user list", "énumération", "author=", "email"), "pii"),
    # 5) Reconnaissance / abus de fonction (xmlrpc, surface, versions).
    # Placé APRÈS les classes fortes : « credential »/« namespace » ne doivent
    # pas surclasser un simple vecteur d'abus ou de surface.
    (("xml-rpc", "xmlrpc", "multicall", "getusersblogs", "getcomments",
      "namespace", "attack surface", "surface d'attaque", "readme", "license",
      "version", "empreinte", "fingerprint", "waf", "cdn", "media endpoint"),
     "recon"),
]

# ── Narratifs structurés par mots-clés (donnée, chemin, permet ensuite) ──────
# Le premier motif qui matche le message donne le narratif spécifique.
# (mots-clés, narratif français, narratif anglais)
_NARRATIVE: List[Tuple[Tuple[str, ...], Tuple[str, str, str], Tuple[str, str, str]]] = [
    (("wp2shell", "rce", "batch"),
     ("Exécution de code arbitraire sur le serveur (pré-authentification).",
      "Appel non authentifié de l'API REST batch vulnérable du cœur.",
      "Contrôle total : lecture de toute la base, dépôt de backdoor, rebond interne."),
     ("Arbitrary code execution on the server (pre-authentication).",
      "Unauthenticated call to the core's vulnerable REST batch API.",
      "Full control: read the whole database, drop a backdoor, pivot internally.")),
    (("upload",),
     ("Dépôt de fichier arbitraire (potentiel webshell).",
      "Formulaire / endpoint d'upload sans restriction de type.",
      "Exécution de code à distance puis contrôle complet du site."),
     ("Arbitrary file upload (potential webshell).",
      "Upload form or endpoint without file type restriction.",
      "Remote code execution, then full control of the site.")),
    (("nulled", "nullé", "webshell", "backdoor", "malware", "parrot", "balada",
      "socgholish", "skimmer"),
     ("Code malveillant déjà présent (compromission active).",
      "Backdoor / injection déposée lors d'une intrusion antérieure.",
      "Persistance de l'attaquant, vol de données et redirections frauduleuses."),
     ("Malicious code already present (active compromise).",
      "Backdoor or injection dropped during an earlier intrusion.",
      "Attacker persistence, data theft and fraudulent redirects.")),
    (("auth bypass", "auth-bypass", "2fa", "role simulation", "privilege"),
     ("Accès à un compte administrateur.",
      "Contournement d'authentification ou secret faible côté plugin.",
      "Prise de contrôle de l'admin WordPress (plugins, utilisateurs, contenu)."),
     ("Access to an administrator account.",
      "Authentication bypass or weak secret in a plugin.",
      "Takeover of the WordPress dashboard (plugins, users, content).")),
    (("takeover", "nxdomain", "dangling"),
     ("Contrôle d'un (sous-)domaine ou d'une ressource de confiance.",
      "Enregistrement DNS pointant vers un service tiers réclamable.",
      "Servir du contenu malveillant sous une origine légitime (phishing, vol de session)."),
     ("Control of a trusted (sub)domain or resource.",
      "DNS record pointing to a claimable third-party service.",
      "Serve malicious content from a legitimate origin (phishing, session theft).")),
    (("wp-config", ".env", ".git", "dump", "backup", "sauvegarde", "database",
      "adminer", "phpmyadmin"),
     ("Identifiants base de données et secrets du site.",
      "Fichier de configuration / sauvegarde téléchargeable sans authentification.",
      "Accès direct à la base et compromission complète du site."),
     ("Database credentials and site secrets.",
      "Configuration file or backup downloadable without authentication.",
      "Direct database access and full compromise of the site.")),
    (("debug.log", "set-cookie", "session"),
     ("Cookies de session / secrets journalisés.",
      "Fichier debug.log exposé publiquement.",
      "Vol de session administrateur (account takeover) sans mot de passe."),
     ("Logged session cookies or secrets.",
      "debug.log file publicly exposed.",
      "Administrator session theft (account takeover) without a password.")),
    (("application password",),
     ("Jeton d'accès API complet contournant la double authentification.",
      "Endpoint des mots de passe applicatifs exposé.",
      "Accès programmatique complet au site sans 2FA."),
     ("Full API access token bypassing two-factor authentication.",
      "Application passwords endpoint exposed.",
      "Full programmatic access to the site without 2FA.")),
    (("user enum", "énumération", "user list", "author="),
     ("Liste des comptes réels (identifiants, parfois emails).",
      "Endpoint REST /wp/v2/users ou énumération par auteur, sans authentification.",
      "Force brute ciblée des comptes et spear-phishing des administrateurs."),
     ("List of real accounts (usernames, sometimes emails).",
      "REST endpoint /wp/v2/users or author enumeration, without authentication.",
      "Targeted brute force of the accounts and spear-phishing of administrators.")),
    (("pingback",),
     ("Accès au réseau interne / métadonnées cloud via le serveur.",
      "XML-RPC pingback.ping détourné (SSRF).",
      "Scan interne, lecture de métadonnées cloud, amplification DDoS."),
     ("Access to the internal network or cloud metadata through the server.",
      "Abused XML-RPC pingback.ping (SSRF).",
      "Internal scan, cloud metadata read, DDoS amplification.")),
    (("ssrf",),
     ("Requêtes émises depuis le serveur vers des cibles internes.",
      "Endpoint passant une URL utilisateur à un client HTTP sans allowlist.",
      "Accès à des services internes, métadonnées cloud, pivot réseau."),
     ("Requests sent by the server to internal targets.",
      "Endpoint passing a user URL to an HTTP client without an allowlist.",
      "Access to internal services, cloud metadata, network pivot.")),
    (("multicall", "xml-rpc", "xmlrpc"),
     ("Amplification de force brute et surface d'abus.",
      "xmlrpc.php actif (system.multicall) sans authentification.",
      "Test de milliers de mots de passe par requête, amplification."),
     ("Brute force amplification and abuse surface.",
      "xmlrpc.php active (system.multicall) without authentication.",
      "Thousands of passwords tried per request, amplification.")),
    (("cache deception", "cache", "logged-in"),
     ("Contenu dynamique / privé servi depuis un cache public.",
      "Cache mal isolé ou déception de cache par URL d'apparence statique.",
      "Fuite de réponses privées (données de compte, contenu authentifié)."),
     ("Dynamic or private content served from a public cache.",
      "Poorly isolated cache or cache deception through a static-looking URL.",
      "Leak of private responses (account data, authenticated content).")),
    (("cors", "access-control-allow-origin", "origin"),
     ("Lecture de données authentifiées par un site tiers.",
      "Politique CORS permissive (réflexion d'origine, credentials autorisés).",
      "Vol de session ou de données via un site contrôlé par l'attaquant."),
     ("Authenticated data read by a third-party site.",
      "Permissive CORS policy (origin reflection, credentials allowed).",
      "Session or data theft through a site controlled by the attacker.")),
    (("directory listing", "exposed", "exposé", "disclosure"),
     ("Fichiers et ressources listés / téléchargeables.",
      "Répertoire ou fichier sensible accessible sans authentification.",
      "Cartographie du site et récupération de ressources sensibles."),
     ("Listed or downloadable files and resources.",
      "Sensitive directory or file reachable without authentication.",
      "Mapping of the site and retrieval of sensitive resources.")),
    (("tls 1.0", "tls 1.1", "cipher", "certificate", "certificat", "mixed content", "hsts"),
     ("Interception du trafic (données en transit).",
      "Chiffrement faible/obsolète ou absence de HSTS (position réseau requise).",
      "Déchiffrement / altération du trafic, vol de session (MITM)."),
     ("Traffic interception (data in transit).",
      "Weak or obsolete encryption, or no HSTS (network position required).",
      "Traffic decryption or tampering, session theft (MITM).")),
    (("csp", "content-security-policy", "x-frame", "clickjacking", "x-content-type",
      "security header"),
     ("Absence de barrière contre XSS / clickjacking.",
      "En-têtes de sécurité manquants ou trop permissifs.",
      "Amplifie l'impact d'une faille XSS/clickjacking (vol de session)."),
     ("No barrier against XSS or clickjacking.",
      "Missing or overly permissive security headers.",
      "Amplifies the impact of an XSS or clickjacking flaw (session theft).")),
    (("webhook",),
     ("Réception d'événements sans validation de signature (à auditer).",
      "Endpoint récepteur de webhook exposé (validation non vérifiable à distance).",
      "Actions forgées possibles si la signature n'est pas vérifiée côté serveur."),
     ("Events received without signature validation (to audit).",
      "Exposed webhook receiver endpoint (validation not verifiable remotely).",
      "Forged actions possible if the signature is not checked server-side.")),
    (("bibliothèque js", "prototype pollution", "vulnérable"),
     ("Faille connue dans une bibliothèque front chargée.",
      "Version vulnérable servie par le thème / plugin / CDN.",
      "XSS ou prototype pollution selon la lib (vol de session, exécution JS)."),
     ("Known flaw in a loaded front-end library.",
      "Vulnerable version served by the theme, plugin or CDN.",
      "XSS or prototype pollution depending on the library (session theft, JS execution).")),
]

# ── Narratif générique par classe (repli quand aucun motif ne matche) ────────
_CLASS_NARRATIVE = {
    "fr": {
        "controle": (
            "Contrôle du site (exécution de code ou compte administrateur).",
            "Exploitation de la faille identifiée.",
            "Prise de contrôle complète : vol de toutes les données, défacement, rebond."),
        "secrets": (
            "Identifiants ou secrets (base de données, clés, session).",
            "Lecture directe de la ressource exposée.",
            "Accès authentifié, rebond vers d'autres services, compromission."),
        "pii": (
            "Données personnelles (emails, comptes).",
            "Lecture d'un endpoint public.",
            "Phishing ciblé et force brute des comptes réels."),
        "prive": (
            "Contenu privé ou accès au réseau interne.",
            "Requête non authentifiée.",
            "Fuite de données confidentielles ou pivot interne."),
        "recon": (
            "Informations techniques (versions, chemins, composants).",
            "Observation passive du site.",
            "Prépare une attaque ciblée sur une faille connue."),
    },
    "en": {
        "controle": (
            "Control of the site (code execution or administrator account).",
            "Exploitation of the identified flaw.",
            "Full takeover: theft of all data, defacement, pivot."),
        "secrets": (
            "Credentials or secrets (database, keys, session).",
            "Direct read of the exposed resource.",
            "Authenticated access, pivot to other services, compromise."),
        "pii": (
            "Personal data (emails, accounts).",
            "Read of a public endpoint.",
            "Targeted phishing and brute force of real accounts."),
        "prive": (
            "Private content or access to the internal network.",
            "Unauthenticated request.",
            "Leak of confidential data or internal pivot."),
        "recon": (
            "Technical information (versions, paths, components).",
            "Passive observation of the site.",
            "Prepares a targeted attack on a known flaw."),
    },
}


def classify(check_name: Optional[str], message: Optional[str],
             finding: Optional[dict] = None) -> str:
    """Classe d'accès d'un constat.

    Priorité : access_class explicite du finding > affinage par message >
    défaut du check > 'recon'.
    """
    if finding and finding.get("access_class") in _CLASS_ORDER:
        return finding["access_class"]
    m = (message or "").lower()
    for keys, cls in _CLASS_REFINE:
        if any(k in m for k in keys):
            return cls
    return _CLASS_BY_CHECK.get(check_name or "", "recon")


def narrative(check_name: Optional[str], message: Optional[str],
              finding: Optional[dict] = None, lang=None) -> dict:
    """Narratif structuré : {classe, emoji, label, data, path, enables}.

    Si le finding porte un narratif `impact` à la source, il prime (il est
    écrit dans la langue du check, non traduit).
    """
    code = normalize_lang(lang)
    cls = classify(check_name, message, finding)
    emoji, label, _ = class_meta(cls, code)
    if finding and isinstance(finding.get("impact"), dict):
        imp = finding["impact"]
        return {"classe": cls, "emoji": emoji, "label": label,
                "data": imp.get("data"), "path": imp.get("path"),
                "enables": imp.get("enables")}
    m = (message or "").lower()
    data = path = enables = None
    for keys, fr, en in _NARRATIVE:
        if any(k in m for k in keys):
            data, path, enables = fr if code == "fr" else en
            break
    if data is None:
        texts = _CLASS_NARRATIVE.get(code, _CLASS_NARRATIVE[DEFAULT_LANG])
        data, path, enables = texts.get(cls, texts["recon"])
    return {"classe": cls, "emoji": emoji, "label": label,
            "data": data, "path": path, "enables": enables}


# ── Extraction d'un exemple concret « ce qu'un attaquant récolte » ──────────
# But : montrer au client les VRAIES données récupérables sur son site (comptes,
# emails, secrets…) pour rendre l'impact tangible. Toujours CAVIARDÉ.
_EMAIL_RE = re.compile(r'([A-Za-z0-9])[A-Za-z0-9._%+\-]*(@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})')
_SECRET_RE = re.compile(
    r'(?i)\b(pass(?:word)?|secret|api[_-]?key|token|auth[_-]?key|db_password|'
    r'authorization|bearer)\b\s*[:=]?\s*\S+')
_EMOJI_RE = re.compile(
    '[\U0001F000-\U0001FAFF☀-➿⬀-⯿←-⇿️]')
# Lignes de « cadrage » du check (pas de la donnée récoltée) à écarter.
_META_LINE = re.compile(
    r'^\s*(impact|response|recommendation|reco|référence|reference|detail|détail|'
    r'interpretation|fault code|matched indicators|remédiation|note|snippet|'
    r'http\s+\d|content-type)\b', re.I)


def redact(text: str) -> str:
    """Caviarde emails (garde 1re lettre + domaine) et secrets évidents."""
    text = _EMAIL_RE.sub(lambda m: m.group(1) + '•••' + m.group(2), text)
    text = _SECRET_RE.sub(lambda m: m.group(1) + ' •••', text)
    return text


def harvest_example(evidence: Optional[str], limit: int = 190) -> Optional[str]:
    """Extrait un exemple concret et CAVIARDÉ de ce qu'un attaquant récolte.

    Nettoie l'évidence brute du check (emojis, lignes de cadrage, XML), garde les
    lignes porteuses de données, caviarde, tronque. Renvoie None si rien d'utile.
    """
    if not evidence:
        return None
    ev = _EMOJI_RE.sub('', str(evidence))
    lines = [ln.strip() for ln in ev.splitlines() if ln.strip()]
    keep = [ln for ln in lines
            if not _META_LINE.match(ln) and '<?xml' not in ln and not ln.startswith('<')]
    text = ' '.join(keep) if keep else ' '.join(lines)
    text = re.sub(r'\s+', ' ', redact(text)).strip()
    if len(text) < 8:
        return None
    return text[:limit] + ('…' if len(text) > limit else '')


def exposure_surface(results, lang=None) -> List[dict]:
    """Synthèse « Surface d'exposition » : accès PROUVÉS groupés par classe.

    Ne retient que les findings confidence=confirmed et de sévérité non-INFO -
    le narratif solide et défendable en rapport client. Renvoie une liste de
    blocs {key, emoji, label, blurb, findings:[(check_name, finding)...]} dans
    l'ordre des classes (pire → moindre), classes vides omises.
    """
    buckets = {k: [] for k in _CLASS_ORDER}
    for r in results:
        check_name = getattr(r, "check_name", "")
        for f in getattr(r, "findings", []) or []:
            if f.get("severity") == "INFO":
                continue
            if f.get("confidence", "confirmed") != "confirmed":
                continue
            cls = classify(check_name, f.get("message", ""), f)
            buckets[cls].append((check_name, f))
    out = []
    for key in _CLASS_ORDER:
        if not buckets[key]:
            continue
        emoji, label, blurb = class_meta(key, lang)
        out.append({"key": key, "emoji": emoji, "label": label,
                    "blurb": blurb, "findings": buckets[key]})
    return out


# ── Exposition aux bots opportunistes ───────────────────────────────────────
# Ce que les scanners de masse sondent sur des milliers de WordPress : failles
# connues exploitées en masse, fichiers qui livrent des identifiants, récolte
# de comptes pour la force brute, et compromission déjà en place. Dérivé des
# constats existants, sans requête : un signal = un constat réalisé (statut
# ok), hors INFO, confirmé ou de sévérité HIGH/CRITICAL.

# Seuil EPSS « exploitation probable » retenu pour ce bloc (10 %), le même que
# vulnerability_scan pour « activement exploitée ».
OPPORTUNISTIC_EPSS_THRESHOLD = 0.10

OPPORTUNISTIC_VECTORS = ("mass_exploit_cve", "credential_leak",
                         "credential_harvesting", "active_compromise")

_VECTOR_TEXT = {
    "fr": {
        "mass_exploit_cve": (
            "Failles connues exploitées en masse",
            "CVE au catalogue CISA KEV, wp2shell (API REST batch) ou probabilité "
            "d'exploitation EPSS d'au moins 10 % : les bots les essaient sur "
            "chaque WordPress trouvé."),
        "credential_leak": (
            "Fuite d'identifiants et de fichiers sensibles",
            "Fichiers lus en un GET par les bots (.env, wp-config, debug.log, "
            "dumps SQL, Adminer, phpMyAdmin) : identifiants de base de données "
            "et secrets livrés sans attaque."),
        "credential_harvesting": (
            "Récolte de comptes et force brute",
            "Énumération des utilisateurs, connexion ou XML-RPC exposés, comptes "
            "à risque (admin, test) : la matière des campagnes de force brute."),
        "active_compromise": (
            "Compromission déjà présente",
            "Indices d'une infection en place (ClickFix, EtherHiding, malware, "
            "cloaking, extensions nullées) : le site sert peut-être déjà une "
            "campagne."),
    },
    "en": {
        "mass_exploit_cve": (
            "Known flaws exploited at scale",
            "CVEs in the CISA KEV catalog, wp2shell (REST batch API) or an EPSS "
            "exploitation probability of at least 10%: bots try them on every "
            "WordPress they find."),
        "credential_leak": (
            "Credential and sensitive file leaks",
            "Files bots read in a single GET (.env, wp-config, debug.log, SQL "
            "dumps, Adminer, phpMyAdmin): database credentials and secrets "
            "handed over without an attack."),
        "credential_harvesting": (
            "Account harvesting and brute force",
            "User enumeration, exposed login or XML-RPC, risky accounts (admin, "
            "test): the raw material of brute force campaigns."),
        "active_compromise": (
            "Compromise already present",
            "Signs of an infection in place (ClickFix, EtherHiding, malware, "
            "cloaking, nulled plugins): the site may already serve a campaign."),
    },
}

_LEAK_RE = re.compile(
    r"\.env\b|wp-config|debug\.log|\.sql\b|sql dump|dump sql|database dump|"
    r"dump de (?:la )?base|adminer|phpmyadmin", re.I)
_USER_ENUM_RE = re.compile(
    r"user enumeration|énumération|enumerat|user list|exposes individual user|"
    r"author=|/wp/v2/users|compte à risque|risky account", re.I)
_LOGIN_SURFACE_RE = re.compile(
    r"wp-login|xml-?rpc|login page|page de connexion|multicall|getusersblogs",
    re.I)
_LOGIN_CHECKS = frozenset({"brute_force_login", "wp_features", "rest_api"})


def _epss(finding: dict) -> Optional[float]:
    scoring = finding.get("scoring")
    value = scoring.get("epss") if isinstance(scoring, dict) else None
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _is_signal(finding: dict) -> bool:
    severity = finding.get("severity", "INFO")
    if severity == "INFO":
        return False
    return (finding.get("confidence", "confirmed") == "confirmed"
            or severity in ("HIGH", "CRITICAL"))


def opportunistic_vectors(check_name: str, finding: dict) -> List[Tuple[str, str]]:
    """Vecteurs (et motif lisible) auxquels un constat contribue."""
    if not _is_signal(finding):
        return []
    message = str(finding.get("message", ""))
    haystack = f"{message} {finding.get('url', '')}"
    out = []
    epss = _epss(finding)
    kev = finding.get("kev") or ((finding.get("scoring") or {}).get("kev")
                                 if isinstance(finding.get("scoring"), dict) else None)
    if kev:
        out.append(("mass_exploit_cve", "CISA KEV"))
    elif check_name == "rest_batch":
        out.append(("mass_exploit_cve", "wp2shell"))
    elif epss is not None and epss >= OPPORTUNISTIC_EPSS_THRESHOLD:
        out.append(("mass_exploit_cve", f"EPSS {epss * 100:.0f}%"))
    m = _LEAK_RE.search(haystack)
    if m:
        out.append(("credential_leak", m.group(0).lower()))
    if _USER_ENUM_RE.search(message):
        out.append(("credential_harvesting", "user enumeration"))
    elif check_name in _LOGIN_CHECKS and _LOGIN_SURFACE_RE.search(message):
        out.append(("credential_harvesting", "login / XML-RPC"))
    if is_compromise_indicator(check_name, finding):
        out.append(("active_compromise", check_name))
    return out


def opportunistic_exposure(results, lang=None) -> dict:
    """Bloc « Opportunistic Bot Exposure » (clé JSON ``opportunistic_exposure``).

    Renvoie {exposed, signal_count, title, lead, vectors:[{key, label,
    description, signals:[{check, message, severity, confidence, url,
    reason}]}]} ; seuls les vecteurs porteurs d'au moins un signal sont
    listés, dans l'ordre de OPPORTUNISTIC_VECTORS. Un même constat peut
    nourrir plusieurs vecteurs ; ``signal_count`` compte les constats.
    """
    texts = _VECTOR_TEXT.get(normalize_lang(lang), _VECTOR_TEXT[DEFAULT_LANG])
    buckets = {k: [] for k in OPPORTUNISTIC_VECTORS}
    findings_seen = set()
    for r in ok_results(list(results or [])):
        check_name = getattr(r, "check_name", "")
        for f in getattr(r, "findings", []) or []:
            for key, reason in opportunistic_vectors(check_name, f):
                buckets[key].append({
                    "check": check_name,
                    "message": f.get("message", ""),
                    "severity": f.get("severity", "INFO"),
                    "confidence": f.get("confidence", "confirmed"),
                    "url": f.get("url", ""),
                    "reason": reason,
                })
                findings_seen.add(id(f))
    vectors = []
    for key in OPPORTUNISTIC_VECTORS:
        if not buckets[key]:
            continue
        label, description = texts[key]
        vectors.append({"key": key, "label": label, "description": description,
                        "signals": buckets[key]})
    count = len(findings_seen)
    return {
        "exposed": bool(vectors),
        "signal_count": count,
        "title": t("opp.title", lang),
        "lead": t("opp.lead", lang, count=count) if vectors else t("opp.none", lang),
        "vectors": vectors,
    }
