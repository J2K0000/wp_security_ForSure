"""Statut wordpress.org des thèmes (plugin_status + vulndb.wporg).

Réponses calquées sur l'API publique themes/info/1.2 (theme_information),
relevée le 2026-12-16 : 200 + fiche pour un thème publié (champs name, slug,
version, last_updated « AAAA-MM-JJ »...), 404 + {"error": "Theme not found"}
pour un slug inconnu comme pour un thème suspendu.
"""
from datetime import datetime, timezone

import responses

from tests.conftest import make_check
from wp_security_forsure.scanner.checks.plugin_status import PluginStatusCheck
from wp_security_forsure.scanner.vulndb import wporg

NOW = int(datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc).timestamp())

ACTIVE = {"name": "Twenty Twenty-Four", "slug": "twentytwentyfour",
          "version": "1.6", "last_updated": "2026-08-19",
          "last_updated_time": "2026-08-19 22:52:41",
          "creation_time": "2023-11-07 19:26:45", "requires": "6.4",
          "requires_php": "7.0", "sections": {"description": "long"},
          "download_link": "https://downloads.wordpress.org/theme/x.zip"}
OLD = {"name": "Vieux Thème", "slug": "vieux-theme", "version": "2.0.1",
       "last_updated": "2022-03-01", "last_updated_time": "2022-03-01 10:00:00"}
NOT_FOUND = {"error": "Theme not found"}


def _serve(slug, body, status=200):
    responses.add(responses.GET, wporg.theme_info_url(slug), json=body, status=status)


def _run(*themes, plugins=()):
    chk = make_check(PluginStatusCheck)
    chk._now = NOW
    inv_t = [t if isinstance(t, dict) else {"slug": t, "version": "1.0", "source": "ver_param"}
             for t in themes]
    inv_p = [{"slug": p, "version": None, "source": "ver_param"} for p in plugins]
    chk.context = {"inventory": {"core": None, "plugins": inv_p, "themes": inv_t}}
    return chk.run().findings


def test_theme_info_url_targets_the_public_themes_api():
    assert wporg.theme_info_url("astra") == (
        "https://api.wordpress.org/themes/info/1.2/?action=theme_information"
        "&request[slug]=astra")
    assert wporg.theme_page_url("astra") == "https://wordpress.org/themes/astra/"


@responses.activate
def test_active_recent_theme_gives_no_finding():
    _serve("twentytwentyfour", ACTIVE)
    assert _run("twentytwentyfour") == []
    assert len(responses.calls) == 1
    assert responses.calls[0].request.method == "GET"


@responses.activate
def test_theme_not_updated_for_two_years_is_probably_abandoned():
    _serve("vieux-theme", OLD)
    findings = _run({"slug": "vieux-theme", "version": "1.9", "source": "style"})
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "MEDIUM" and f["confidence"] == "potential"
    assert f["message"].startswith("Thème vieux-theme : probablement abandonné")
    assert "2022-03-01" in f["message"]
    assert "plus de 2 ans" in f["message"]
    assert "version détectée : 1.9" in f["evidence"]
    assert "themes/info/1.2" in f["evidence"]
    assert f["url"] == "https://wordpress.org/themes/vieux-theme/"


@responses.activate
def test_absent_or_custom_theme_is_reported_explicitly_as_info():
    _serve("mon-theme-maison", NOT_FOUND, status=404)
    _serve("astra-child", NOT_FOUND, status=404)
    findings = _run("mon-theme-maison", "astra-child")
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "INFO" and f["confidence"] == "potential"
    assert "Thèmes absents du répertoire wordpress.org" in f["message"]
    assert "retirés" in f["message"]
    assert "mon-theme-maison" in f["message"]
    assert "astra-child (thème enfant probable)" in f["message"]
    assert "ne distingue pas un thème retiré" in f["evidence"]


@responses.activate
def test_closed_theme_is_high():
    _serve("theme-ferme", {"name": "Fermé", "slug": "theme-ferme", "closed": True,
                           "closed_date": "2026-10-01", "reason_text": "Security Issue"},
           status=404)
    findings = _run("theme-ferme")
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "Thème theme-ferme : fermé sur wordpress.org le 2026-10-01" in findings[0]["message"]


@responses.activate
def test_unreachable_api_is_unknown_not_a_conclusion():
    responses.add(responses.GET, wporg.theme_info_url("astra"), status=503)
    findings = _run("astra")
    assert len(findings) == 1
    assert findings[0]["severity"] == "INFO"
    assert "thème astra" in findings[0]["message"]


@responses.activate
def test_invalid_theme_slug_is_never_sent():
    findings = _run("Bad Slug!")
    assert findings == []
    assert len(responses.calls) == 0


@responses.activate
def test_theme_record_is_cached_seven_days():
    _serve("twentytwentyfour", ACTIVE)
    _run("twentytwentyfour")
    _run("twentytwentyfour")
    assert len(responses.calls) == 1     # deuxième lecture : cache disque


@responses.activate
def test_plugins_and_themes_are_both_checked():
    responses.add(responses.GET, wporg.plugin_info_url("contact-form-7"),
                  json={"name": "CF7", "slug": "contact-form-7", "version": "6.0",
                        "last_updated": "2026-11-20 4:29pm GMT"}, status=200)
    _serve("vieux-theme", OLD)
    findings = _run("vieux-theme", plugins=["contact-form-7"])
    assert [f["message"].split(" :")[0] for f in findings] == ["Thème vieux-theme"]
    urls = [c.request.url for c in responses.calls]
    assert any("/plugins/info/1.2/" in u for u in urls)
    assert any("/themes/info/1.2/" in u for u in urls)
    assert all("api.wordpress.org" in u for u in urls)
