"""Commande ``diff`` : comparaison de deux rapports JSON (wp_security_forsure.diff).

Codes de sortie : 0 sans régression critique confirmée, 1 si un constat
CRITICAL confirmé est ajouté ou si un constat passe à CRITICAL confirmé,
2 en cas d'erreur d'usage ou de rapport illisible.
"""
import json

import pytest

from wp_security_forsure import __main__ as cli
from wp_security_forsure import diff as d
from wp_security_forsure.scanner import status as st
from wp_security_forsure.scanner.checks.base import CheckResult
from wp_security_forsure.scanner.reporters.json_reporter import JSONReporter

TARGET = "https://cible.test"


def _f(message, severity="HIGH", confidence="confirmed", url=TARGET):
    return {"message": message, "severity": severity,
            "confidence": confidence, "url": url, "evidence": ""}


def _report(*results, target=TARGET):
    """Rapport minimal au format JSON de l'outil."""
    return {
        "scan": {"target": target, "date": "2026-12-16T10:00:00+00:00",
                 "tool": "wp_security_ForSure 0.2.0"},
        "results": [{"check_name": name, "title": f"Titre {name}",
                     "status": status, "findings": list(findings)}
                    for name, status, findings in results],
    }


def _ok(name, *findings):
    return (name, "ok", findings)


def _write(tmp_path, name, report):
    path = tmp_path / name
    path.write_text(json.dumps(report), encoding="utf-8")
    return str(path)


# ── Comparaison ──────────────────────────────────────────────────────────

def test_identical_reports_have_no_difference():
    rep = _report(_ok("a", _f("x"), _f("y", "LOW")))
    diff = d.compare(rep, rep)
    assert diff["summary"] == {"added": 0, "resolved": 0, "changed": 0,
                               "unchanged": 2, "critical_regressions": 0,
                               "regression": False}
    assert d.exit_code(diff) == 0


def test_added_and_resolved_findings():
    old = _report(_ok("a", _f("ancien constat")))
    new = _report(_ok("a", _f("nouveau constat")))
    diff = d.compare(old, new)
    assert [e["message"] for e in diff["added"]] == ["nouveau constat"]
    assert [e["message"] for e in diff["resolved"]] == ["ancien constat"]
    assert diff["changed"] == []


def test_normalisation_ignores_case_spaces_punctuation_and_trailing_slash():
    old = _report(_ok("a", _f("Fichier  .env accessible.", url=TARGET + "/.env/")))
    new = _report(_ok("a", _f("fichier .env ACCESSIBLE", url=TARGET + "/.env")))
    diff = d.compare(old, new)
    assert diff["summary"]["unchanged"] == 1
    assert diff["added"] == diff["resolved"] == []


def test_counter_update_is_a_change_not_an_add_and_resolve():
    old = _report(_ok("users", _f("3 utilisateurs énumérés", "MEDIUM")))
    new = _report(_ok("users", _f("4 utilisateurs énumérés", "HIGH")))
    diff = d.compare(old, new)
    assert diff["added"] == diff["resolved"] == []
    assert len(diff["changed"]) == 1
    change = diff["changed"][0]
    assert change["old"] == {"severity": "MEDIUM", "confidence": "confirmed",
                             "message": "3 utilisateurs énumérés"}
    assert change["new"] == {"severity": "HIGH", "confidence": "confirmed"}
    assert change["worsened"] is True


def test_improvement_is_a_change_not_a_regression():
    old = _report(_ok("a", _f("x", "CRITICAL")))
    new = _report(_ok("a", _f("x", "MEDIUM")))
    diff = d.compare(old, new)
    assert diff["changed"][0]["worsened"] is False
    assert d.exit_code(diff) == 0


def test_same_finding_twice_is_matched_one_to_one():
    old = _report(_ok("a", _f("dup")))
    new = _report(_ok("a", _f("dup"), _f("dup")))
    diff = d.compare(old, new)
    assert diff["summary"]["unchanged"] == 1
    assert len(diff["added"]) == 1


def test_checks_not_performed_on_one_side_are_not_compared():
    old = _report(_ok("a", _f("x")), ("b", "error", []))
    new = _report(("a", "error", []), _ok("b", _f("y", "CRITICAL")))
    diff = d.compare(old, new)
    assert diff["added"] == diff["resolved"] == []
    assert diff["not_comparable"] == ["a", "b"]
    assert d.exit_code(diff) == 0


def test_check_present_on_one_side_only_is_compared_when_performed():
    old = _report(_ok("a"))
    new = _report(_ok("a"), _ok("c", _f("z", "LOW")))
    diff = d.compare(old, new)
    assert [e["check"] for e in diff["added"]] == ["c"]
    assert diff["not_comparable"] == []


# ── Régressions critiques (code 1) ───────────────────────────────────────

def test_confirmed_critical_added_is_a_regression():
    old = _report(_ok("a"))
    new = _report(_ok("a", _f("faille", "CRITICAL")))
    diff = d.compare(old, new)
    assert diff["summary"]["critical_regressions"] == 1
    assert d.exit_code(diff) == 1


def test_potential_critical_added_is_not_a_regression():
    old = _report(_ok("a"))
    new = _report(_ok("a", _f("faille", "CRITICAL", "potential")))
    assert d.exit_code(d.compare(old, new)) == 0


def test_worsening_to_confirmed_critical_is_a_regression():
    for before in (_f("faille", "HIGH"), _f("faille", "CRITICAL", "potential")):
        old = _report(_ok("a", before))
        new = _report(_ok("a", _f("faille", "CRITICAL")))
        diff = d.compare(old, new)
        assert diff["changed"][0]["worsened"] is True
        assert d.exit_code(diff) == 1


def test_confirmed_critical_already_present_is_not_a_regression():
    rep = _report(_ok("a", _f("faille", "CRITICAL")))
    assert d.exit_code(d.compare(rep, rep)) == 0


# ── Rendus ───────────────────────────────────────────────────────────────

def _sample_diff():
    old = _report(_ok("a", _f("résolu"), _f("2 comptes", "MEDIUM")))
    new = _report(_ok("a", _f("ajouté", "CRITICAL"), _f("5 comptes", "HIGH")))
    return d.compare(old, new)


def test_render_text_english_by_default():
    out = d.render_text(_sample_diff())
    assert out.startswith("Comparison of two audit reports")
    assert "  + [CRITICAL] ajouté" in out
    assert "  - [HIGH] résolu" in out
    assert "  ! [MEDIUM/confirmed -> HIGH/confirmed] 5 comptes" in out
    assert "Regression: 1 confirmed CRITICAL finding(s) added or worsened." in out


def test_render_text_french():
    out = d.render_text(_sample_diff(), "fr")
    assert out.startswith("Comparaison de deux rapports d'audit")
    assert "Nouveaux constats (1)" in out and "Constats disparus (1)" in out
    assert "Régression : 1 constat(s) CRITICAL" in out


def test_render_text_without_difference():
    rep = _report(_ok("a", _f("x")))
    out = d.render_text(d.compare(rep, rep))
    assert "No difference between the two reports." in out
    assert "No confirmed critical regression." in out


def test_render_json_is_redacted():
    old = _report(_ok("a"))
    new = _report(_ok("a", _f("Fuite DB_PASSWORD=Sup3rSecretValue42", "HIGH")))
    raw = d.render_json(d.compare(old, new))
    data = json.loads(raw)
    assert data["summary"]["added"] == 1
    assert "Sup3rSecretValue42" not in raw


# ── Lecture des rapports ─────────────────────────────────────────────────

def test_real_json_reports_round_trip(tmp_path):
    def report(*findings):
        r = CheckResult("security_headers", "t", "d", "MEDIUM", not findings)
        for message, severity in findings:
            r.add_finding(message, severity=severity)
        st.set_status(r, st.STATUS_OK)
        return json.loads(JSONReporter([r], TARGET, {}).generate())
    old = report(("En-tête CSP absent", "MEDIUM"))
    new = report(("En-tête CSP absent", "MEDIUM"), ("HSTS absent", "LOW"))
    diff = d.compare(d.load_report(_write(tmp_path, "o.json", old)),
                     d.load_report(_write(tmp_path, "n.json", new)))
    assert diff["summary"]["added"] == 1 and diff["summary"]["unchanged"] == 1
    assert diff["new"]["target"] == TARGET


def test_unreadable_and_invalid_reports_raise(tmp_path):
    with pytest.raises(d.DiffError):
        d.load_report(str(tmp_path / "absent.json"))
    bad = tmp_path / "bad.json"
    bad.write_text("{pas du json", encoding="utf-8")
    with pytest.raises(d.DiffError):
        d.load_report(str(bad))
    with pytest.raises(d.DiffError, match="results"):
        d.load_report(_write(tmp_path, "other.json", {"foo": 1}))


# ── CLI ──────────────────────────────────────────────────────────────────

def test_cli_diff_terminal_exit_0(tmp_path, capsys):
    rep = _report(_ok("a", _f("x")))
    code = cli.main(["diff", _write(tmp_path, "o.json", rep),
                     _write(tmp_path, "n.json", rep)])
    assert code == 0
    assert "Comparison of two audit reports" in capsys.readouterr().out


def test_cli_diff_exit_1_on_critical_regression(tmp_path, capsys):
    old = _write(tmp_path, "o.json", _report(_ok("a")))
    new = _write(tmp_path, "n.json", _report(_ok("a", _f("faille", "CRITICAL"))))
    assert cli.main(["diff", old, new, "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["regression"] is True


def test_cli_diff_writes_output_file_in_french(tmp_path, capsys):
    rep = _write(tmp_path, "o.json", _report(_ok("a", _f("x"))))
    out = tmp_path / "diff.txt"
    assert cli.main(["diff", rep, rep, "--output", str(out), "--lang", "fr"]) == 0
    assert out.read_text(encoding="utf-8").startswith("Comparaison de deux rapports")
    assert str(out) in capsys.readouterr().out


def test_cli_diff_json_inferred_from_output_extension(tmp_path):
    rep = _write(tmp_path, "o.json", _report(_ok("a", _f("x"))))
    out = tmp_path / "diff.json"
    assert cli.main(["diff", rep, rep, "--output", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["unchanged"] == 1


def test_cli_diff_exit_2_on_unreadable_report(tmp_path, capsys):
    good = _write(tmp_path, "o.json", _report(_ok("a")))
    bad = tmp_path / "bad.json"
    bad.write_text("{pas du json", encoding="utf-8")
    assert cli.main(["diff", good, str(bad)]) == 2
    assert cli.main(["diff", good, str(tmp_path / "absent.json")]) == 2
    err = capsys.readouterr().err
    assert "cannot read" in err


@pytest.mark.parametrize("argv", [
    ["diff"],
    ["diff", "seul.json"],
    ["diff", "a.json", "b.json", "--format", "html"],
])
def test_cli_diff_usage_errors_exit_2(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2


def test_cli_diff_sends_no_request(tmp_path, monkeypatch):
    import requests

    def boom(*a, **k):
        raise AssertionError("diff ne doit émettre aucune requête")
    monkeypatch.setattr(requests.Session, "request", boom)
    rep = _write(tmp_path, "o.json", _report(_ok("a", _f("x"))))
    assert cli.main(["diff", rep, rep]) == 0
