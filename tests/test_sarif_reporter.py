"""Rapport SARIF 2.1.0 (reporters.sarif_reporter) et option --format sarif."""
import json

import pytest

from wp_security_forsure import PROJECT_URL, TOOL_NAME, __version__
from wp_security_forsure import __main__ as cli
from wp_security_forsure.i18n import check_title
from wp_security_forsure.scanner import status as st
from wp_security_forsure.scanner.checks.base import CheckResult
from wp_security_forsure.scanner.engine import ScanEngine
from wp_security_forsure.scanner.reporters import FORMATS, get_reporter
from wp_security_forsure.scanner.reporters.sarif_reporter import (
    LEVEL_BY_SEVERITY, SARIF_SCHEMA, SARIFReporter, finding_fingerprint)

TARGET = "https://cible.test"


def _result(name, *findings, status=st.STATUS_OK, severity="HIGH"):
    r = CheckResult(name, f"Titre {name}", f"Description {name}", severity,
                    not findings)
    for f in findings:
        r.add_finding(**f)
    return st.set_status(r, status)


def _sample():
    return [
        _result("sensitive_files",
                {"message": "Fichier .env accessible", "severity": "CRITICAL",
                 "evidence": "DB_PASSWORD=Sup3rSecretValue42",
                 "url": TARGET + "/.env"}),
        _result("security_headers",
                {"message": "En-tête CSP absent", "severity": "MEDIUM"},
                {"message": "Referrer-Policy absente", "severity": "LOW"},
                {"message": "Serveur : nginx", "severity": "INFO"},
                severity="MEDIUM"),
        _result("vulnerability_scan",
                {"message": "CVE-2024-0001 dans x", "severity": "HIGH",
                 "scoring": {"cve_ids": ["CVE-2024-0001"],
                             "kev": {"date_added": "2024-05-01"}}}),
        _result("rest_api", status=st.STATUS_ERROR),
    ]


def _doc(results=None, config=None):
    return json.loads(SARIFReporter(results if results is not None else _sample(),
                                    TARGET, config or {}).generate())


def test_sarif_envelope():
    doc = _doc()
    assert doc["$schema"] == SARIF_SCHEMA
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == TOOL_NAME
    assert driver["version"] == __version__
    assert driver["informationUri"] == PROJECT_URL
    assert doc["runs"][0]["automationDetails"]["id"] == f"{TOOL_NAME}/cible.test/"


def test_one_rule_per_performed_check():
    doc = _doc()
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["sensitive_files", "security_headers",
                                        "vulnerability_scan"]
    assert rules[0]["shortDescription"]["text"] == "Titre sensitive_files"
    for res in doc["runs"][0]["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]


def test_severity_mapping():
    assert LEVEL_BY_SEVERITY == {"CRITICAL": "error", "HIGH": "error",
                                 "MEDIUM": "warning", "LOW": "note",
                                 "INFO": "note"}
    levels = {r["message"]["text"]: (r["level"], r["properties"]["security-severity"])
              for r in _doc()["runs"][0]["results"]}
    assert levels["Fichier .env accessible"] == ("error", "9.5")
    assert levels["CVE-2024-0001 dans x"] == ("error", "8.0")
    assert levels["En-tête CSP absent"] == ("warning", "5.5")
    assert levels["Referrer-Policy absente"] == ("note", "2.0")


def test_info_findings_and_failed_checks_are_left_out():
    texts = [r["message"]["text"] for r in _doc()["runs"][0]["results"]]
    assert "Serveur : nginx" not in texts
    assert len(texts) == 4
    assert all(r["ruleId"] != "rest_api" for r in _doc()["runs"][0]["results"])


def test_location_is_the_finding_url_or_the_target():
    res = {r["message"]["text"]: r for r in _doc()["runs"][0]["results"]}
    loc = lambda r: r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc(res["Fichier .env accessible"]) == TARGET + "/.env"
    assert loc(res["En-tête CSP absent"]) == TARGET


def test_fingerprints_are_stable_and_distinct():
    first = [r["partialFingerprints"] for r in _doc()["runs"][0]["results"]]
    again = [r["partialFingerprints"] for r in _doc(list(reversed(_sample())))
             ["runs"][0]["results"]]
    assert sorted(map(str, first)) == sorted(map(str, again))
    values = [fp["wpSecurityForsureFinding/v1"] for fp in first]
    assert len(set(values)) == len(values)
    # Casse, espaces et barre oblique finale n'y changent rien.
    a = finding_fingerprint("c", {"message": "Fichier  .ENV", "url": TARGET + "/x/"})
    b = finding_fingerprint("c", {"message": "fichier .env", "url": TARGET + "/x"})
    assert a == b


def test_cve_and_kev_properties():
    res = [r for r in _doc()["runs"][0]["results"] if r["ruleId"] == "vulnerability_scan"][0]
    assert res["properties"]["cve_ids"] == ["CVE-2024-0001"]
    assert res["properties"]["cisa_kev"] == {"date_added": "2024-05-01"}


def test_secrets_are_redacted():
    raw = SARIFReporter(_sample(), TARGET, {}).generate()
    assert "Sup3rSecretValue42" not in raw
    assert "DB_PASSWORD=" in raw


def test_rules_follow_the_report_language():
    def run(lang):
        r = _result("security_headers", {"message": "m", "severity": "LOW"})
        r.title = check_title("security_headers", "", "fr")   # titre déclaré
        return _doc([r], {"lang": lang})["runs"][0]
    fr, en = run("fr"), run("en")
    assert fr["properties"]["lang"] == "fr" and en["properties"]["lang"] == "en"
    assert (fr["tool"]["driver"]["rules"][0]["shortDescription"]["text"]
            == check_title("security_headers", "", "fr"))
    assert (en["tool"]["driver"]["rules"][0]["shortDescription"]["text"]
            == check_title("security_headers", "", "en"))
    assert check_title("security_headers", "", "fr") != check_title(
        "security_headers", "", "en")


def test_incomplete_audit_is_not_a_clean_sarif():
    inv = _doc()["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False          # rest_api en erreur
    notes = inv["toolExecutionNotifications"]
    assert [(n["level"], n["properties"]) for n in notes] == [
        ("error", {"check": "rest_api", "status": "error"})]
    assert notes[0]["message"]["text"].startswith("rest_api: ")


def test_skipped_check_is_a_note_and_keeps_the_audit_complete():
    skipped = _result("backup_files", status=st.STATUS_SKIPPED)
    skipped.skip_reason = {"en": "not run without --authorized",
                           "fr": "non lancé sans --authorized"}
    ok = _result("security_headers", {"message": "m", "severity": "LOW"})
    inv = _doc([ok, skipped], {"lang": "fr"})["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is True
    assert inv["toolExecutionNotifications"] == [{
        "level": "note",
        "message": {"text": "backup_files: non lancé sans --authorized"},
        "properties": {"check": "backup_files", "status": "skipped"}}]


def test_complete_audit_has_no_notification():
    inv = _doc(_sample()[:3])["runs"][0]["invocations"][0]
    assert inv == {"executionSuccessful": True}


def test_empty_audit_is_valid_sarif():
    doc = _doc([])
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_is_a_registered_format():
    assert "sarif" in FORMATS
    assert isinstance(get_reporter("sarif", [], TARGET, {}), SARIFReporter)


@pytest.mark.parametrize("name, expected", [
    ("audit.sarif", "sarif"), ("AUDIT.SARIF", "sarif"), ("audit.json", "json"),
    ("audit.html", "html"), ("audit.txt", "terminal")])
def test_format_from_extension(name, expected):
    assert cli.resolve_format(None, name) == expected


def test_cli_writes_sarif_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(ScanEngine, "run_all",
                        lambda self, on_progress=None: _sample())
    out = tmp_path / "audit.sarif"
    code = cli.main(["audit", TARGET, "--output", str(out), "--quiet"])
    assert code == 1    # constat CRITICAL confirmé
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 4


def test_cli_sarif_on_stdout(monkeypatch, capsys):
    monkeypatch.setattr(ScanEngine, "run_all",
                        lambda self, on_progress=None: _sample()[1:2])
    assert cli.main(["audit", TARGET, "--format", "sarif", "--quiet"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["$schema"] == SARIF_SCHEMA
