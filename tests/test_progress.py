"""Progression de l'audit : rappel ``on_progress`` de ScanEngine.run_all(),
affichage CLI sur stderr et option --quiet."""
import io
import json

import pytest
import responses

from wp_security_forsure import __main__ as cli
from wp_security_forsure.scanner import status as st
from wp_security_forsure.scanner.access_tiers import TIER_UNLINKED
from wp_security_forsure.scanner.checks.base import BaseCheck, CheckResult
from wp_security_forsure.scanner.engine import CHECK_REGISTRY, ScanEngine

TARGET = "https://cible.test"


class _OneRequest(BaseCheck):
    name = "fake_one_request"
    title = "Faux check A"
    description = "Une requête GET"

    def run(self):
        self.http_get("/")
        return self._result


class _Broken(BaseCheck):
    name = "fake_broken"
    title = "Faux check B"
    description = "Lève une exception"

    def run(self):
        raise RuntimeError("panne simulée")


class _Guessed(BaseCheck):
    name = "fake_guessed"
    title = "Faux check C"
    description = "Chemins devinés (niveau 2)"
    access_tier = TIER_UNLINKED

    def run(self):  # pragma: no cover - jamais lancé sans --authorized
        raise AssertionError("check de niveau 2 lancé sans autorisation")


@pytest.fixture
def fake_registry(monkeypatch):
    for cls in (_OneRequest, _Broken, _Guessed):
        monkeypatch.setitem(CHECK_REGISTRY, cls.name, cls)
    return [_OneRequest.name, _Broken.name, _Guessed.name]


def _engine(names):
    return ScanEngine(TARGET, {"timeout": 5, "authorized": False,
                               "skip_reachability": True}, names)


def _run(names, callback):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(responses.GET, TARGET + "/", body="<html></html>", status=200)
        return _engine(names).run_all(on_progress=callback)


def test_events_before_and_after_each_check(fake_registry):
    events = []
    results = _run(fake_registry, events.append)
    assert [(e["phase"], e["index"], e["name"]) for e in events] == [
        ("start", 1, "fake_one_request"), ("done", 1, "fake_one_request"),
        ("start", 2, "fake_broken"), ("done", 2, "fake_broken"),
        ("start", 3, "fake_guessed"), ("done", 3, "fake_guessed")]
    assert all(e["total"] == 3 for e in events)
    assert [e.get("status") for e in events if e["phase"] == "done"] == [
        "ok", "error", "skipped"]
    assert [r.status for r in results] == ["ok", "error", "skipped"]


def test_events_carry_requests_and_elapsed_time(fake_registry):
    events = []
    _run(fake_registry, events.append)
    assert events[0]["requests"] == 0          # avant le premier check
    assert events[1]["requests"] == 1          # une requête GET consommée
    counts = [e["requests"] for e in events]
    assert counts == sorted(counts)
    elapsed = [e["elapsed"] for e in events]
    assert all(isinstance(x, float) and x >= 0 for x in elapsed)
    assert elapsed == sorted(elapsed)


def test_failing_callback_never_breaks_the_audit(fake_registry):
    def boom(event):
        raise ValueError("affichage en panne")
    results = _run(fake_registry, boom)
    assert [r.status for r in results] == ["ok", "error", "skipped"]


def test_no_callback_is_the_previous_behaviour(fake_registry):
    results = _run(fake_registry, None)
    assert [r.check_name for r in results] == fake_registry


# ── Affichage CLI ────────────────────────────────────────────────────────

class _Tty(io.StringIO):
    def isatty(self):
        return True


def _events():
    return [
        {"phase": "start", "index": 1, "total": 2, "name": "a", "requests": 0,
         "elapsed": 0.0},
        {"phase": "done", "index": 1, "total": 2, "name": "a", "requests": 3,
         "elapsed": 1.25, "status": "ok"},
        {"phase": "start", "index": 2, "total": 2, "name": "b", "requests": 3,
         "elapsed": 1.3},
        {"phase": "done", "index": 2, "total": 2, "name": "b", "requests": 3,
         "elapsed": 1.4, "status": "error"},
    ]


def test_printer_without_terminal_prints_done_lines_only():
    out = io.StringIO()
    printer = cli.ProgressPrinter(out, "en")
    for e in _events():
        printer(e)
    assert out.getvalue().splitlines() == [
        "[1/2] a: done (3 request(s), 1.2 s)",
        "[2/2] b: error (3 request(s), 1.4 s)"]
    assert "\x1b" not in out.getvalue()


def test_printer_on_terminal_rewrites_the_running_line():
    out = _Tty()
    printer = cli.ProgressPrinter(out, "fr")
    for e in _events():
        printer(e)
    text = out.getvalue()
    assert "\r\x1b[2K[1/2] a..." in text
    assert "[2/2] b : erreur (3 requête(s), 1.4 s)\n" in text


def _fake_run_all(results):
    def run_all(self, on_progress=None):
        if on_progress is not None:
            for i, r in enumerate(results, 1):
                base = {"index": i, "total": len(results), "name": r.check_name,
                        "requests": i, "elapsed": 0.1 * i}
                on_progress({"phase": "start", **base})
                on_progress({"phase": "done", "status": r.status, **base})
        return results
    return run_all


def _results():
    r = CheckResult("security_headers", "t", "d", "LOW", True)
    return [st.set_status(r, st.STATUS_OK)]


def test_cli_progress_goes_to_stderr_and_keeps_stdout_clean(monkeypatch, capsys):
    monkeypatch.setattr(ScanEngine, "run_all", _fake_run_all(_results()))
    assert cli.main(["audit", TARGET, "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["summary"]["audit_status"] == "complete"
    assert "[1/1] security_headers: done (1 request(s), 0.1 s)" in captured.err


def test_cli_progress_follows_the_language(monkeypatch, capsys):
    monkeypatch.setattr(ScanEngine, "run_all", _fake_run_all(_results()))
    cli.main(["audit", TARGET, "--format", "json", "--lang", "fr"])
    assert "[1/1] security_headers : terminé (1 requête(s), 0.1 s)" in \
        capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--quiet", "-q"])
def test_cli_quiet_silences_progress(monkeypatch, capsys, flag):
    seen = {}

    def run_all(self, on_progress=None):
        seen["callback"] = on_progress
        return _results()
    monkeypatch.setattr(ScanEngine, "run_all", run_all)
    assert cli.main(["audit", TARGET, "--format", "json", flag]) == 0
    captured = capsys.readouterr()
    assert seen["callback"] is None
    assert captured.err == ""
    json.loads(captured.out)


def test_cli_passes_a_progress_printer_by_default(monkeypatch, capsys):
    seen = {}

    def run_all(self, on_progress=None):
        seen["callback"] = on_progress
        return _results()
    monkeypatch.setattr(ScanEngine, "run_all", run_all)
    cli.main(["audit", TARGET, "--format", "json"])
    assert isinstance(seen["callback"], cli.ProgressPrinter)
