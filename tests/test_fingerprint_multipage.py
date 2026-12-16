"""Inventaire multi-pages : fingerprint relit le HTML des pages internes déjà
visitées par visit_profiles (context["visited_pages"]), sans requête de plus.

Une extension de formulaire, de réservation ou WooCommerce ne charge souvent
ses ressources que sur la page qui l'utilise : absente de l'accueil, elle doit
quand même être inventoriée, puis transmise à vulnerability_scan.
"""
import re

import responses

from tests.conftest import make_check
from wp_security_forsure.scanner.checks.fingerprint import FingerprintCheck
from wp_security_forsure.scanner.checks.visit_profiles import VisitProfilesCheck
from wp_security_forsure.scanner.checks.vulnerability_scan import VulnerabilityScanCheck
from wp_security_forsure.scanner.engine import ScanEngine

TARGET = "https://cible.test"
DEFAULT = {"authorized": False}

HOME = ("<html><head>"
        "<link rel='stylesheet' href='https://cible.test/wp-content/themes/astra/style.css?ver=4.1.0'>"
        "<script src='https://cible.test/wp-content/plugins/elementor/assets/frontend.js?ver=3.18.0'></script>"
        "</head><body><a href='/reservation/'>Réserver</a>"
        "<a href='/contact/'>Contact</a></body></html>")
BOOKING = ("<html><head>"
           "<link rel='stylesheet' href='https://cible.test/wp-content/plugins/booking-calendar-pro/css/app.css?ver=2.4.1'>"
           "<script src='https://cible.test/wp-content/plugins/elementor/assets/frontend.js?ver=9.9.9'></script>"
           "</head><body>Calendrier</body></html>")
CONTACT = ("<html><head>"
           "<script src='https://cible.test/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.2.0'></script>"
           "<link rel='stylesheet' href='https://cible.test/wp-content/themes/astra-child/style.css?ver=1.0'>"
           "</head><body><form class='wpcf7-form'></form></body></html>")
VISITED = [(f"{TARGET}/reservation/", BOOKING), (f"{TARGET}/contact/", CONTACT)]


def _serve_site(rsps):
    """Accueil, pages internes ; tout le reste répond 404."""
    html = {"Content-Type": "text/html; charset=utf-8"}

    def cb(req):
        path = re.sub(r"^https://cible\.test", "", req.url.split("?")[0])
        body = {"/": HOME, "/reservation/": BOOKING, "/contact/": CONTACT}.get(path)
        if body is None:
            return 404, html, "<html>introuvable</html>"
        return 200, html, body
    rsps.add_callback(responses.GET, re.compile(r"https://cible\.test/.*"), callback=cb)


def _fingerprint(visited=None, config=DEFAULT):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _serve_site(rsps)
        chk = make_check(FingerprintCheck, config=config)
        chk.context = {} if visited is None else {"visited_pages": list(visited)}
        result = chk.run()
        calls = [c.request.url for c in rsps.calls]
    return chk.context["inventory"], result, calls


def _slugs(items):
    return {i["slug"]: i for i in items}


def test_plugin_only_on_internal_page_is_inventoried():
    inv, result, _ = _fingerprint(VISITED)
    plugins = _slugs(inv["plugins"])
    assert "booking-calendar-pro" in plugins
    assert plugins["booking-calendar-pro"]["version"] == "2.4.1"
    assert plugins["booking-calendar-pro"]["source"] == "ver_param"
    assert "contact-form-7" in plugins
    assert plugins["contact-form-7"]["version"] == "5.2.0"
    assert "astra-child" in _slugs(inv["themes"])
    summary = next(f for f in result.findings if f["message"].startswith("Empreinte"))
    assert "accueil + 2 page(s) interne(s)" in summary["evidence"]
    assert "plugin:booking-calendar-pro" in summary["evidence"]
    assert "theme:astra-child" in summary["evidence"]


def test_home_version_wins_over_internal_page_version():
    inv, _, _ = _fingerprint(VISITED)
    assert _slugs(inv["plugins"])["elementor"]["version"] == "3.18.0"


def test_internal_pages_cost_no_extra_request():
    _, _, without = _fingerprint(None)
    _, _, with_pages = _fingerprint(VISITED)
    assert sorted(with_pages) == sorted(without)
    assert not any("/reservation/" in u or "/contact/" in u for u in with_pages)


def test_without_visit_profiles_behaviour_is_unchanged():
    inv, result, _ = _fingerprint(None)
    assert set(_slugs(inv["plugins"])) == {"elementor"}
    assert set(_slugs(inv["themes"])) == {"astra"}
    summary = next(f for f in result.findings if f["message"].startswith("Empreinte"))
    assert "Pages analysées" not in summary["evidence"]


def test_malformed_visited_pages_are_ignored():
    inv, _, _ = _fingerprint([None, ("x",), (f"{TARGET}/vide/", ""), VISITED[0]])
    assert "booking-calendar-pro" in _slugs(inv["plugins"])


def test_internal_only_plugin_reaches_vulnerability_scan():
    inv, _, _ = _fingerprint(VISITED)
    queried = []

    class _Cache:
        def get_or_fetch(self, type_, slug, client, ttl_days=7, now=None):
            queried.append((type_, slug))
            return None, False

    chk = make_check(VulnerabilityScanCheck)
    chk.context = {"inventory": inv}
    chk._cache = _Cache()
    chk._client = lambda t, s: None
    chk.run()
    assert ("plugin", "booking-calendar-pro") in queried
    assert ("plugin", "contact-form-7") in queried


def test_visit_profiles_shares_internal_pages_html():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _serve_site(rsps)
        chk = make_check(VisitProfilesCheck, config=DEFAULT)
        chk.context = {}
        chk.run()
    pages = dict(chk.context["visited_pages"])
    assert set(pages) == {f"{TARGET}/reservation/", f"{TARGET}/contact/"}
    assert "booking-calendar-pro" in pages[f"{TARGET}/reservation/"]
    assert f"{TARGET}/" not in pages   # l'accueil est relu par fingerprint


def test_engine_chain_visit_profiles_then_fingerprint():
    config = {"timeout": 5, "authorized": False, "skip_reachability": True,
              "checks": ["visit_profiles", "fingerprint"]}
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _serve_site(rsps)
        engine = ScanEngine(TARGET, config)
        engine.run_all()
    plugins = _slugs(engine.context["inventory"]["plugins"])
    assert "booking-calendar-pro" in plugins
    assert "contact-form-7" in plugins
