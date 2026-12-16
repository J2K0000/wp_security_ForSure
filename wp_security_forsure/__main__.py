"""wp_security_ForSure: passive WordPress security audit

Usage:
  wp-security-forsure audit https://example.com
  wp-security-forsure audit https://example.com --checks ssl_tls,security_headers
  wp-security-forsure audit https://example.com --output report.html   # format from the extension
  wp-security-forsure audit https://example.com --format sarif -o results.sarif
  wp-security-forsure audit https://example.com --authorized   # owner's written permission
  wp-security-forsure audit https://example.com --lang fr      # French report and interface
  wp-security-forsure diff old.json new.json                   # compare two JSON reports
  wp-security-forsure list                      # available checks
  wp-security-forsure vulncache --info          # CVE cache state
  wp-security-forsure vulncache --clear         # clear the CVE cache
  wp-security-forsure refresh-epss              # download the EPSS snapshot (network)
  wp-security-forsure refresh-kev               # download the CISA KEV catalog (network)

Exit codes: see EXIT_CODES_HELP (shown by --help).
"""

import argparse
import io
import sys
from datetime import datetime, timezone
from pathlib import Path
import yaml

# Console Windows : forcer UTF-8 pour les emojis/accents des rapports.
try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except (AttributeError, ValueError):
    pass

from . import __version__
from .i18n import DEFAULT_LANG, SUPPORTED_LANGS, normalize_lang, t
from .scanner.engine import ScanEngine, UnknownCheckError, check_catalog, priority_label
from .scanner.reporters import FORMATS, get_reporter
from .scanner.status import audit_is_complete
from .scanner.vulndb.cache import epss_path, kev_path, vulncache_path

EXIT_OK = 0
EXIT_CRITICAL = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

# Textes d'aide dans la langue par défaut (anglais) ; build_parser(lang)
# construit l'aide dans une autre langue.
EXIT_CODES_HELP = t("cli.epilog")
RENDER_HELP = t("cli.help.render")
AUTHORIZED_HELP = t("cli.help.authorized")

_FORMAT_BY_EXTENSION = {".html": "html", ".htm": "html", ".json": "json",
                        ".sarif": "sarif", ".md": "markdown",
                        ".markdown": "markdown"}

ACTIONS = ["audit", "list", "vulncache", "refresh-epss", "refresh-kev", "diff"]


def load_config():
    cfg_path = Path(__file__).parent / "config.yaml"
    if cfg_path.exists():
        with open(cfg_path, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


def list_checks(lang=None, fmt="terminal"):
    """Liste générée depuis le registre du moteur (nom, titre, description,
    priorité, niveau d'accès, opt-in, dépendances) : tout check découvert y
    figure, sans liste à maintenir."""
    catalog = check_catalog(lang)
    if fmt == "json":
        import json
        print(json.dumps({"count": len(catalog), "checks": catalog},
                         indent=2, ensure_ascii=False))
        return EXIT_OK
    if fmt in ("markdown", "md", "llm"):
        print(f"# {t('cli.list.heading', lang, count=len(catalog))}\n")
        print("| Check | Priority | Tier | Opt-in | Title |")
        print("|---|---|---|---|---|")
        for check in catalog:
            opt = check.get("opt_in") or ("authorized" if check.get("requires_authorized") else "")
            print(f"| `{check['name']}` | {check['priority']} | {check['access_tier']} | {opt} | {check['title']} |")
        return EXIT_OK
    print(t("cli.list.heading", lang, count=len(catalog)))
    current = object()
    for check in catalog:
        prio = check["priority"]
        if prio != current:
            current = prio
            label = priority_label(prio, lang)
            if label:
                heading = t("cli.list.priority", lang, prio=prio, label=label)
            elif prio:
                heading = t("cli.list.priority_bare", lang, prio=prio)
            else:
                heading = t("cli.list.priority_none", lang)
            print(f"\n{heading}")
        print(f"  {check['name']:<20} {check['title']}")
        if check["description"]:
            print(f"  {'':<20} {check['description']}")
    return EXIT_OK


def refresh_epss(dest, url="https://epss.cyentia.com/epss_scores-current.csv.gz",
                 opener=None):
    """Télécharge et décompresse le snapshot EPSS vers `dest` (CSV).

    `opener(url, timeout)` renvoie un flux binaire (défaut urllib). Seule sortie
    réseau du projet ; explicitement opt-in via la commande refresh-epss.
    """
    import gzip
    if opener is None:
        import urllib.request
        opener = lambda u, timeout=60: urllib.request.urlopen(u, timeout=timeout)
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with opener(url, timeout=60) as resp:
        data = resp.read()
    csv_bytes = gzip.decompress(data)
    dest.write_bytes(csv_bytes)
    return dest


# Borne de lecture du flux KEV (environ 1,5 Mio fin 2026) : protège la RAM.
KEV_MAX_BYTES = 32 * 1024 * 1024


def refresh_kev(dest, url=None, session=None, timeout=60):
    """Télécharge le catalogue CISA KEV (JSON, licence CC0) vers `dest`.

    Réseau opt-in (commande refresh-kev), jamais pendant un audit. Une seule
    requête GET, par une session munie de la garde passive (méthode et
    destination) ; corps borné à KEV_MAX_BYTES. Le flux est validé avant
    écriture, puis écrit par remplacement atomique : en cas d'échec,
    l'instantané existant est conservé. Renvoie (chemin, nombre d'entrées,
    version du catalogue) ; lève requests.RequestException ou ValueError.
    """
    import json
    import os
    import requests
    from . import USER_AGENT
    from .scanner.checks.base import install_passive_guard
    from .scanner.vulndb.kev import KEV_URL, validate_feed

    url = url or KEV_URL
    session = session or requests.Session()
    install_passive_guard(session)
    resp = session.get(url, timeout=timeout, stream=True,
                       headers={"Accept": "application/json",
                                "User-Agent": USER_AGENT})
    try:
        resp.raise_for_status()
        chunks, total = [], 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > KEV_MAX_BYTES:
                raise ValueError("flux KEV trop volumineux : téléchargement "
                                 f"interrompu au-delà de {KEV_MAX_BYTES} octets")
            chunks.append(chunk)
    finally:
        resp.close()
    body = b"".join(chunks)
    data = json.loads(body.decode("utf-8"))
    count = validate_feed(data)
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_bytes(body)
    os.replace(tmp, dest)
    return dest, count, data.get("catalogVersion")


def _has_confirmed_critical(results) -> bool:
    """True s'il existe au moins un finding CRITICAL de confiance 'confirmed'."""
    return any(
        f.get("severity") == "CRITICAL" and f.get("confidence", "confirmed") == "confirmed"
        for r in results
        for f in r.findings
    )


def exit_code_for(results) -> int:
    """Code de sortie d'un audit (voir EXIT_CODES_HELP).

    Un CRITICAL « potential » (heuristique, à valider humainement) ne fait
    pas échouer. Un CRITICAL confirmé l'emporte sur l'audit incomplet."""
    if _has_confirmed_critical(results):
        return EXIT_CRITICAL
    if not audit_is_complete(results):
        return EXIT_INCOMPLETE
    return EXIT_OK


def resolve_format(fmt, output) -> str:
    """--format explicite, sinon déduit de l'extension de --output."""
    if fmt:
        return fmt
    if output:
        return _FORMAT_BY_EXTENSION.get(Path(output).suffix.lower(), "terminal")
    return "terminal"


def detect_lang(argv=None) -> str:
    """Langue de l'interface avant l'analyse complète des arguments (l'aide
    de --help doit déjà être dans la bonne langue) : option --lang, sinon
    clé ``lang`` de la configuration livrée, sinon anglais."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=None)
    known, _ = pre.parse_known_args(argv)
    if known.lang:
        return normalize_lang(known.lang)
    return normalize_lang(load_config().get("lang") or DEFAULT_LANG)


class ProgressPrinter:
    """Affiche la progression de l'audit sur un flux d'erreur (stderr), jamais
    sur la sortie standard : un rapport JSON ou SARIF envoyé sur stdout reste
    intact. Sur un terminal, la ligne « en cours » est réécrite sur place."""

    def __init__(self, stream=None, lang=None):
        self.stream = stream if stream is not None else sys.stderr
        self.lang = lang
        isatty = getattr(self.stream, "isatty", None)
        self.interactive = bool(isatty and isatty())

    def __call__(self, event: dict) -> None:
        lang = self.lang
        if event["phase"] == "start":
            if self.interactive:
                line = t("cli.progress.start", lang, index=event["index"],
                         total=event["total"], name=event["name"])
                self.stream.write("\r\x1b[2K" + line)
                self.stream.flush()
            return
        status = {"ok": "cli.progress.ok", "error": "cli.progress.error",
                  "skipped": "cli.progress.skipped"}.get(event.get("status"),
                                                         "cli.progress.ok")
        line = t("cli.progress.done", lang, index=event["index"],
                 total=event["total"], name=event["name"], status=t(status, lang),
                 requests=event["requests"], elapsed=event["elapsed"])
        prefix = "\r\x1b[2K" if self.interactive else ""
        self.stream.write(prefix + line + "\n")
        self.stream.flush()


def build_parser(lang=None) -> argparse.ArgumentParser:
    lang = normalize_lang(lang)
    parser = argparse.ArgumentParser(
        prog="wp-security-forsure",
        description=t("cli.description", lang),
        epilog=t("cli.epilog", lang),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    parser.add_argument("action", nargs="?", default="audit", choices=ACTIONS,
                        help=t("cli.help.action", lang))
    parser.add_argument("target", nargs="?", help=t("cli.help.target", lang))
    parser.add_argument("target2", nargs="?", metavar="NEW_REPORT",
                        help=t("cli.help.target2", lang))
    parser.add_argument("--checks", "-c", help=t("cli.help.checks", lang))
    parser.add_argument("--output", "-o", help=t("cli.help.output", lang))
    parser.add_argument("--format", "-f", choices=list(FORMATS), default=None,
                        help=t("cli.help.format", lang))
    parser.add_argument("--lang", choices=list(SUPPORTED_LANGS), default=None,
                        help=t("cli.help.lang", lang))
    parser.add_argument("--quiet", "-q", action="store_true", default=False,
                        help=t("cli.help.quiet", lang))
    parser.add_argument("--timeout", type=int, default=30,
                        help=t("cli.help.timeout", lang))
    parser.add_argument("--delay", type=float, default=None, metavar="SECONDS",
                        help=t("cli.help.delay", lang))
    parser.add_argument("--config", help=t("cli.help.config", lang))
    parser.add_argument("--authorized", action="store_true", default=False,
                        help=t("cli.help.authorized", lang))
    parser.add_argument("--render", action="store_true", default=False,
                        help=t("cli.help.render", lang))
    parser.add_argument("--clear", action="store_true", help=t("cli.help.clear", lang))
    parser.add_argument("--info", action="store_true", help=t("cli.help.info", lang))
    return parser


def run_diff(args, parser, lang) -> int:
    """Action diff : compare deux rapports JSON (aucune requête réseau)."""
    from .diff import (DiffError, compare, exit_code, load_report, render_json,
                       render_markdown, render_text)
    if not args.target or not args.target2:
        parser.error(t("diff.err_args", lang))
    fmt = args.format
    if not fmt and args.output:
        ext = Path(args.output).suffix.lower()
        fmt = _FORMAT_BY_EXTENSION.get(ext, "terminal")
    fmt = fmt or "terminal"
    if fmt not in ("terminal", "json", "markdown", "md", "llm"):
        parser.error(t("diff.err_format", lang))
    try:
        old = load_report(args.target, lang)
        new = load_report(args.target2, lang)
    except DiffError as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    result = compare(old, new)
    if fmt == "json":
        output = render_json(result)
    elif fmt in ("markdown", "md", "llm"):
        output = render_markdown(result, lang)
    else:
        output = render_text(result, lang)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(t("report.saved", lang, path=args.output))
    else:
        sys.stdout.write(output)
    return exit_code(result)


def main(argv=None):
    lang = detect_lang(argv)
    parser = build_parser(lang)
    args = parser.parse_args(argv)
    if args.lang:
        lang = args.lang

    if args.action == "list":
        return list_checks(lang, fmt=args.format or "terminal")

    if args.action == "diff":
        return run_diff(args, parser, lang)

    if args.action == "vulncache":
        from .scanner.vulndb.cache import VulnCache
        path = vulncache_path()
        cache = VulnCache(str(path))
        if args.clear:
            cache.clear()
            print(t("cli.vulncache.cleared", lang, path=path))
        else:
            info = cache.info()
            print(t("cli.vulncache.path", lang, path=path))
            print(t("cli.vulncache.entries", lang, count=info["entries"]))
            if info.get("oldest"):
                oldest = datetime.fromtimestamp(info["oldest"], timezone.utc)
                print(t("cli.vulncache.oldest", lang, day=oldest.date().isoformat()))
        return EXIT_OK

    if args.action == "refresh-epss":
        path = refresh_epss(epss_path())
        print(t("cli.epss.written", lang, path=path))
        return EXIT_OK

    if args.action == "refresh-kev":
        import requests
        try:
            path, count, version = refresh_kev(kev_path(), timeout=args.timeout)
        except (requests.RequestException, ValueError, OSError) as e:
            print(t("cli.kev.failed", lang, error=e), file=sys.stderr)
            return EXIT_INCOMPLETE
        print(t("cli.kev.written", lang, path=path, count=count,
                version=f", version {version}" if version else ""))
        return EXIT_OK

    if not args.target:
        parser.error(t("cli.err.target", lang))
    if args.target2:
        parser.error(t("cli.err.extra", lang, value=args.target2))

    target = args.target.rstrip("/")
    if not target.startswith("http"):
        target = f"https://{target}"

    # Chargement config
    config = load_config()
    if args.config:
        try:
            with open(args.config, encoding="utf-8") as f:
                custom = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError) as e:
            parser.error(t("cli.err.config_unreadable", lang, path=args.config, error=e))
        if not isinstance(custom, dict):
            parser.error(t("cli.err.config_invalid", lang, path=args.config))
        config.update(custom)
    # Langue : --lang, sinon clé `lang` de la configuration, sinon anglais.
    lang = normalize_lang(args.lang or config.get("lang") or lang)
    config["lang"] = lang
    config["timeout"] = args.timeout
    if args.delay is not None:
        if args.delay < 0:
            parser.error(t("cli.err.delay", lang))
        config["request_delay"] = args.delay
        config["unlinked_request_delay"] = max(
            args.delay, float(config.get("unlinked_request_delay") or 0))
    # Niveau 2 : option CLI, ou clé `authorized` de la configuration.
    config["authorized"] = bool(args.authorized or config.get("authorized"))
    # Passe de rendu : option CLI, ou clé `render` de la configuration.
    config["render"] = bool(args.render or config.get("render"))

    # Checks demandés ou tous. Un nom inconnu est une erreur d'usage (code 2).
    checks_list = None
    if args.checks is not None:
        checks_list = [c.strip() for c in args.checks.split(",") if c.strip()]
        if not checks_list:
            parser.error(t("cli.err.no_checks", lang))
    try:
        engine = ScanEngine(target, config, checks_list)
    except UnknownCheckError as e:
        parser.error(t("cli.err.unknown_checks", lang, names=", ".join(e.names)))

    # Lancement du scan ; progression sur stderr (jamais sur stdout).
    progress = None if args.quiet else ProgressPrinter(sys.stderr, lang)
    results = engine.run_all(on_progress=progress)

    # Output : format explicite, sinon déduit de l'extension du fichier.
    fmt = resolve_format(args.format, args.output)
    reporter = get_reporter(fmt, results, target, config)
    if fmt == "terminal" and args.output:
        output = reporter.generate(stream=io.StringIO())
    elif fmt == "terminal":
        reporter.generate()   # affiché directement par Rich
        output = None
    else:
        output = reporter.generate()

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(t("report.saved", lang, path=args.output))
    elif output is not None:
        print(output)

    return exit_code_for(results)


if __name__ == "__main__":
    sys.exit(main())
