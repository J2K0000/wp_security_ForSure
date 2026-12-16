"""Internationalisation : anglais par défaut, français avec --lang fr.

Vérifie le catalogue (chaque clé porte les deux langues, chaque check a son
titre et sa description traduits), la résolution de la langue (option,
configuration, repli) et le rendu des rapports terminal, JSON, HTML et SARIF
dans les deux langues.
"""
import html
import io
import json
import string
from pathlib import Path

import pytest

from wp_security_forsure import __main__ as cli
from wp_security_forsure.i18n import (CHECK_TEXTS, DEFAULT_LANG, MESSAGES,
                                      SUPPORTED_LANGS, lang_from_config,
                                      normalize_lang, pick, t)
from wp_security_forsure.scanner import status as st
from wp_security_forsure.scanner.checks.base import CheckResult
from wp_security_forsure.scanner.checks.high_risk_plugins import HighRiskPluginsCheck
from wp_security_forsure.scanner.engine import CHECK_REGISTRY, ScanEngine, check_catalog
from wp_security_forsure.scanner.reporters.html_reporter import HTMLReporter
from wp_security_forsure.scanner.reporters.json_reporter import JSONReporter
from wp_security_forsure.scanner.reporters.sarif_reporter import SARIFReporter
from wp_security_forsure.scanner.reporters.terminal_reporter import TerminalReporter
from tests.conftest import make_check

TARGET = "https://cible.test"
ROOT = Path(__file__).resolve().parent.parent
EM_DASH = "\u2014"


# ── Catalogue ────────────────────────────────────────────────────────────

def test_default_language_is_english():
    assert DEFAULT_LANG == "en"
    assert SUPPORTED_LANGS == ("en", "fr")


@pytest.mark.parametrize("key", sorted(MESSAGES))
def test_every_message_has_both_languages_with_same_placeholders(key):
    variants = MESSAGES[key]
    assert set(variants) == set(SUPPORTED_LANGS)
    fields = {lang: {f for _, f, _, _ in string.Formatter().parse(text) if f}
              for lang, text in variants.items()}
    assert fields["en"] == fields["fr"], key
    assert all(text.strip() for text in variants.values())


def test_every_registered_check_has_translated_title_and_description():
    missing = [name for name in CHECK_REGISTRY if name not in CHECK_TEXTS]
    assert missing == []
    for name, entry in CHECK_TEXTS.items():
        for field in ("title", "description"):
            assert set(entry[field]) == set(SUPPORTED_LANGS), (name, field)
            assert entry[field]["en"] != entry[field]["fr"] or name == "reachability"


def test_catalog_has_no_em_dash_and_english_has_no_french_quotes():
    for key, variants in MESSAGES.items():
        for text in variants.values():
            assert EM_DASH not in text, key
        assert "«" not in variants["en"] and "»" not in variants["en"], key
    for name, entry in CHECK_TEXTS.items():
        for field in entry.values():
            assert EM_DASH not in "".join(field.values()), name


@pytest.mark.parametrize("raw, expected", [
    (None, "en"), ("", "en"), ("en", "en"), ("fr", "fr"), ("FR", "fr"),
    ("fr-FR", "fr"), ("fr_CA", "fr"), ("de", "en"), ("  Fr ", "fr")])
def test_normalize_lang(raw, expected):
    assert normalize_lang(raw) == expected


def test_t_pick_and_config_helpers():
    assert t("sev.CRITICAL") == t("sev.CRITICAL", "en")
    assert t("report.saved", "fr", path="x.html").endswith("x.html")
    assert pick({"en": "a", "fr": "b"}, "fr") == "b"
    assert pick({"en": "a", "fr": "b"}, "es") == "a"
    assert lang_from_config({}) == "en"
    assert lang_from_config({"lang": "fr"}) == "fr"
    with pytest.raises(KeyError):
        t("cle.inexistante")


def test_bundled_config_defaults_to_english():
    assert cli.load_config().get("lang") == "en"


def test_check_catalog_follows_the_language():
    en = {c["name"]: c for c in check_catalog("en")}
    fr = {c["name"]: c for c in check_catalog("fr")}
    assert en["fingerprint"]["title"] == CHECK_TEXTS["fingerprint"]["title"]["en"]
    assert fr["fingerprint"]["title"] == CHECK_TEXTS["fingerprint"]["title"]["fr"]


# ── Résolution de la langue en CLI ───────────────────────────────────────

@pytest.mark.parametrize("argv, expected", [
    ([], "en"), (["list"], "en"), (["--lang", "fr", "list"], "fr"),
    (["list", "--lang=fr"], "fr"), (["--lang", "en"], "en")])
def test_detect_lang(argv, expected):
    assert cli.detect_lang(argv) == expected


def test_cli_help_in_both_languages(capsys):
    for argv, needle in ((["--help"], "passive, read-only WordPress"),
                         (["--lang", "fr", "--help"], "passif et en lecture seule")):
        with pytest.raises(SystemExit):
            cli.main(argv)
        out = capsys.readouterr().out
        assert needle in out
        assert "--lang" in out and "--quiet" in out and "diff" in out


def test_cli_rejects_unknown_language():
    with pytest.raises(SystemExit) as exc:
        cli.main(["list", "--lang", "de"])
    assert exc.value.code == 2


def test_config_lang_is_used_when_no_option(monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("lang: fr\n", encoding="utf-8")
    seen = {}

    def run_all(self, on_progress=None):
        seen["lang"] = self.config.get("lang")
        return [_ok_result()]
    monkeypatch.setattr(ScanEngine, "run_all", run_all)
    cli.main(["audit", TARGET, "--config", str(cfg), "--format", "json", "-q"])
    assert seen["lang"] == "fr"
    assert json.loads(capsys.readouterr().out)["scan"]["lang"] == "fr"
    cli.main(["audit", TARGET, "--config", str(cfg), "--format", "json", "-q",
              "--lang", "en"])
    assert seen["lang"] == "en"


# ── Rapports ─────────────────────────────────────────────────────────────

def _ok_result():
    # Titre déclaré par le check (français) : les rapports le traduisent.
    r = CheckResult("security_headers", CHECK_REGISTRY["security_headers"].title,
                    "d", "MEDIUM", False)
    r.add_finding("En-tête CSP absent", severity="MEDIUM")
    return st.set_status(r, st.STATUS_OK)


def _results():
    skipped = CheckResult("render", "t", "d", "INFO", True)
    skipped.skip_reason = {"en": "not run (en)", "fr": "non réalisé (fr)"}
    st.set_status(skipped, st.STATUS_SKIPPED)
    return [_ok_result(), skipped]


@pytest.mark.parametrize("lang, heading, title", [
    (None, "AUDIT REPORT", CHECK_TEXTS["security_headers"]["title"]["en"]),
    ("fr", "RAPPORT D'AUDIT", CHECK_TEXTS["security_headers"]["title"]["fr"]),
])
def test_terminal_report_language(lang, heading, title):
    cfg = {"lang": lang} if lang else {}
    out = TerminalReporter(_results(), TARGET, cfg).generate(stream=io.StringIO())
    assert heading in out
    assert title in out
    assert "[MEDIUM]" in out           # code de sévérité, identique en/fr
    assert t("status.audit_complete", lang) in out


def test_terminal_report_skip_reason_follows_language():
    en = TerminalReporter(_results(), TARGET, {}).generate(stream=io.StringIO())
    fr = TerminalReporter(_results(), TARGET, {"lang": "fr"}).generate(stream=io.StringIO())
    assert "not run (en)" in en and "non réalisé (fr)" not in en
    assert "non réalisé (fr)" in fr


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_json_report_language(lang):
    data = json.loads(JSONReporter(_results(), TARGET, {"lang": lang}).generate())
    assert data["scan"]["lang"] == lang
    # Valeurs d'énumération indépendantes de la langue.
    assert data["summary"]["audit_status"] in ("complete", "incomplete")
    assert data["incident_response"]["placement"] in ("top", "annex")
    by_name = {r["check_name"]: r for r in data["results"]}
    assert by_name["security_headers"]["title"] == \
        CHECK_TEXTS["security_headers"]["title"][lang]
    # Le texte du constat reste dans la langue du check.
    assert by_name["security_headers"]["findings"][0]["message"] == "En-tête CSP absent"


def test_json_report_defaults_to_english():
    data = json.loads(JSONReporter(_results(), TARGET, {}).generate())
    assert data["scan"]["lang"] == "en"
    assert data["opportunistic_exposure"]["title"] == "Opportunistic bot exposure"


@pytest.mark.parametrize("lang, html_lang", [(None, "en"), ("fr", "fr")])
def test_html_report_language(lang, html_lang):
    cfg = {"lang": lang} if lang else {}
    page = HTMLReporter(_results(), TARGET, cfg).generate()
    assert f'<html lang="{html_lang}">' in page
    title = CHECK_TEXTS["security_headers"]["title"][html_lang]
    assert html.escape(title, quote=False) in page
    assert html.escape(t("html.target", html_lang), quote=False) in page
    other = "fr" if html_lang == "en" else "en"
    assert html.escape(CHECK_TEXTS["security_headers"]["title"][other],
                       quote=False) not in page
    assert EM_DASH not in page


def test_html_report_contains_no_raw_catalog_key():
    for cfg in ({}, {"lang": "fr"}):
        page = HTMLReporter(_results(), TARGET, cfg).generate()
        for prefix in ("html.", "term.", "report.", "status.", "opp."):
            assert f">{prefix}" not in page


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_sarif_report_language(lang):
    doc = json.loads(SARIFReporter(_results(), TARGET, {"lang": lang}).generate())
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"]["text"] == \
        CHECK_TEXTS["security_headers"]["title"][lang]


# ── Check harmonisé : high_risk_plugins ──────────────────────────────────

@pytest.mark.parametrize("lang, message", [
    (None, "Elementor 3.2.1 detected (plugin with a notable attack surface)."),
    ("fr", "Elementor 3.2.1 détectée (extension à forte surface d'attaque)."),
])
def test_high_risk_plugins_message_language(lang, message):
    chk = make_check(HighRiskPluginsCheck, config={"lang": lang} if lang else None)
    chk.context = {"inventory": {"plugins": [
        {"slug": "elementor", "version": "3.2.1", "source": "ver_param"}]}}
    finding = chk.run().findings[0]
    assert finding["message"] == message
    assert finding["severity"] == "INFO"


# ── Aucun tiret cadratin dans le code et la documentation ────────────────

def test_no_em_dash_in_sources_and_docs():
    files = [p for p in ROOT.joinpath("wp_security_forsure").rglob("*")
             if p.suffix in (".py", ".yaml", ".yml", ".json", ".txt", ".md")]
    files += [p for p in ROOT.joinpath("tests").glob("*.py")]
    files += [p for p in (ROOT / "README.md", ROOT / "README.fr.md",
                          ROOT / "CHANGELOG.md", ROOT / "Dockerfile") if p.exists()]
    offenders = [str(p.relative_to(ROOT)) for p in files
                 if EM_DASH in p.read_text(encoding="utf-8", errors="ignore")]
    assert offenders == []
