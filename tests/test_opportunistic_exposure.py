"""Bloc « exposition aux bots opportunistes » (reporters.impact).

Le bloc regroupe, par vecteur d'attaque des scanners de masse, les constats
déjà produits par les contrôles : il n'émet aucune requête et ne crée aucun
constat. Clé JSON ``opportunistic_exposure`` ; en tête des rapports HTML et
terminal dès qu'un signal existe.
"""
import io
import json

from wp_security_forsure.scanner.checks.base import CheckResult
from wp_security_forsure.scanner.reporters.html_reporter import HTMLReporter
from wp_security_forsure.scanner.reporters.impact import (
    OPPORTUNISTIC_VECTORS, opportunistic_exposure, opportunistic_vectors)
from wp_security_forsure.scanner.reporters.json_reporter import JSONReporter
from wp_security_forsure.scanner.reporters.terminal_reporter import TerminalReporter

TARGET = "https://cible.test"


def _result(check, *findings, status="ok"):
    r = CheckResult(check_name=check, title=check, description="d",
                    severity="HIGH", passed=not findings, status=status)
    for f in findings:
        r.findings.append({"evidence": "", "url": TARGET,
                           "confidence": "confirmed", **f})
    return r


def _keys(block):
    return [v["key"] for v in block["vectors"]]


def _reasons(block, key):
    return [s["reason"] for v in block["vectors"] if v["key"] == key
            for s in v["signals"]]


# ── Vecteur « failles exploitées en masse » ──────────────────────────────

def test_kev_listed_cve_is_a_mass_exploit_signal():
    f = {"message": "CVE-2024-0001 dans l'extension x", "severity": "HIGH",
         "scoring": {"cve_ids": ["CVE-2024-0001"], "kev": True}}
    assert opportunistic_vectors("vulnerability_scan", f) == [
        ("mass_exploit_cve", "CISA KEV")]


def test_rest_batch_is_wp2shell():
    f = {"message": "API REST batch exposée", "severity": "HIGH"}
    assert ("mass_exploit_cve", "wp2shell") in opportunistic_vectors("rest_batch", f)


def test_epss_threshold_is_ten_percent():
    high = {"message": "CVE-2023-1 dans y", "severity": "HIGH",
            "scoring": {"epss": 0.10}}
    low = {"message": "CVE-2023-2 dans y", "severity": "HIGH",
           "scoring": {"epss": 0.0999}}
    assert opportunistic_vectors("vulnerability_scan", high) == [
        ("mass_exploit_cve", "EPSS 10%")]
    assert opportunistic_vectors("vulnerability_scan", low) == []


# ── Vecteur « fuite d'identifiants » ─────────────────────────────────────

def test_sensitive_files_are_credential_leaks():
    for message, reason in (("Fichier .env accessible", ".env"),
                            ("Sauvegarde wp-config.php.bak lisible", "wp-config"),
                            ("debug.log exposé", "debug.log"),
                            ("Dump SQL téléchargeable (backup.sql)", "dump sql"),
                            ("Adminer accessible", "adminer"),
                            ("phpMyAdmin exposé", "phpmyadmin")):
        f = {"message": message, "severity": "HIGH"}
        assert ("credential_leak", reason) in opportunistic_vectors("sensitive_files", f)


def test_leak_can_be_read_from_the_url():
    f = {"message": "Fichier exposé", "severity": "CRITICAL",
         "url": TARGET + "/.env"}
    assert ("credential_leak", ".env") in opportunistic_vectors("sensitive_files", f)


# ── Vecteur « récolte de comptes » ───────────────────────────────────────

def test_user_enumeration_and_login_surface_are_harvesting():
    enum = {"message": "Énumération des utilisateurs via /wp/v2/users",
            "severity": "MEDIUM"}
    login = {"message": "XML-RPC actif : system.multicall disponible",
             "severity": "MEDIUM"}
    assert ("credential_harvesting", "user enumeration") in \
        opportunistic_vectors("user_enumeration", enum)
    assert ("credential_harvesting", "login / XML-RPC") in \
        opportunistic_vectors("wp_features", login)


def test_login_wording_outside_login_checks_is_not_a_signal():
    f = {"message": "Lien vers wp-login dans le pied de page", "severity": "LOW"}
    assert opportunistic_vectors("info_disclosure", f) == []


# ── Vecteur « compromission déjà présente » ──────────────────────────────

def test_malware_finding_is_active_compromise():
    f = {"message": "Script injecté (EtherHiding)", "severity": "CRITICAL"}
    assert ("active_compromise", "malware_detection") in \
        opportunistic_vectors("malware_detection", f)


# ── Filtre des signaux ───────────────────────────────────────────────────

def test_info_and_weak_potential_findings_are_not_signals():
    info = {"message": "Fichier .env accessible", "severity": "INFO"}
    weak = {"message": "Fichier .env accessible", "severity": "MEDIUM",
            "confidence": "potential"}
    strong = {"message": "Fichier .env accessible", "severity": "HIGH",
              "confidence": "potential"}
    assert opportunistic_vectors("sensitive_files", info) == []
    assert opportunistic_vectors("sensitive_files", weak) == []
    assert opportunistic_vectors("sensitive_files", strong) == [
        ("credential_leak", ".env")]


# ── Bloc complet ─────────────────────────────────────────────────────────

def _mixed_results():
    return [
        _result("vulnerability_scan",
                {"message": "CVE-2024-0001 dans x", "severity": "CRITICAL",
                 "scoring": {"kev": True}}),
        _result("sensitive_files",
                {"message": "Fichier .env accessible", "severity": "CRITICAL"}),
        _result("user_enumeration",
                {"message": "Énumération des utilisateurs via ?author=1",
                 "severity": "MEDIUM"}),
        _result("malware_detection",
                {"message": "Script injecté (ClickFix)", "severity": "CRITICAL"}),
        _result("security_headers",
                {"message": "En-tête CSP absent", "severity": "LOW"}),
    ]


def test_block_groups_signals_by_vector_in_fixed_order():
    block = opportunistic_exposure(_mixed_results())
    assert block["exposed"] is True
    assert _keys(block) == list(OPPORTUNISTIC_VECTORS)
    assert block["signal_count"] == 4
    assert "4 signal(s)" in block["lead"]
    assert block["title"] == "Opportunistic bot exposure"
    assert _reasons(block, "mass_exploit_cve") == ["CISA KEV"]
    sig = block["vectors"][1]["signals"][0]
    assert set(sig) == {"check", "message", "severity", "confidence", "url", "reason"}
    assert sig["check"] == "sensitive_files"


def test_one_finding_feeding_two_vectors_counts_once():
    r = _result("sensitive_files",
                {"message": "debug.log exposé : énumération des comptes possible",
                 "severity": "HIGH"})
    block = opportunistic_exposure([r])
    assert _keys(block) == ["credential_leak", "credential_harvesting"]
    assert block["signal_count"] == 1


def test_no_signal_gives_an_unexposed_block():
    block = opportunistic_exposure(
        [_result("security_headers", {"message": "CSP absente", "severity": "LOW"})])
    assert block == {"exposed": False, "signal_count": 0,
                     "title": "Opportunistic bot exposure",
                     "lead": ("No signal targeted by opportunistic bots was "
                              "found on the checks performed."),
                     "vectors": []}


def test_checks_not_performed_are_ignored():
    r = _result("sensitive_files", {"message": "Fichier .env accessible",
                                    "severity": "CRITICAL"}, status="error")
    assert opportunistic_exposure([r])["exposed"] is False


def test_block_is_localized():
    block = opportunistic_exposure(_mixed_results(), "fr")
    assert block["title"] == "Exposition aux bots opportunistes"
    assert block["vectors"][0]["label"] == "Failles connues exploitées en masse"
    assert "4 signal(s) sur ce site" in block["lead"]


# ── Rapports ─────────────────────────────────────────────────────────────

def test_json_report_carries_the_block():
    data = json.loads(JSONReporter(_mixed_results(), TARGET, {}).generate())
    block = data["opportunistic_exposure"]
    assert block["exposed"] is True
    assert [v["key"] for v in block["vectors"]] == list(OPPORTUNISTIC_VECTORS)


def test_json_report_keeps_the_key_without_signal():
    data = json.loads(JSONReporter([_result("security_headers")], TARGET, {}).generate())
    assert data["opportunistic_exposure"]["exposed"] is False


def test_html_report_shows_the_block_before_the_findings():
    page = HTMLReporter(_mixed_results(), TARGET, {}).generate()
    assert "card bots" in page
    assert "Opportunistic bot exposure" in page
    assert page.index("card bots") < page.index("En-tête CSP absent")


def test_html_report_hides_the_block_without_signal():
    page = HTMLReporter([_result("security_headers")], TARGET, {}).generate()
    assert "card bots" not in page


def test_terminal_report_shows_the_block():
    out = TerminalReporter(_mixed_results(), TARGET, {"lang": "fr"}).generate(
        stream=io.StringIO())
    assert "EXPOSITION AUX BOTS OPPORTUNISTES" in out
    assert "Fuite d'identifiants et de fichiers sensibles" in out
    quiet = TerminalReporter([_result("security_headers")], TARGET, {}).generate(
        stream=io.StringIO())
    assert "OPPORTUNISTIC BOT EXPOSURE" not in quiet
