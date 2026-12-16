"""SARIF 2.1.0 Reporter : constats au format OASIS SARIF.

Compatible avec l'import de GitHub Code Scanning
(``github/codeql-action/upload-sarif``) :

  - une règle par check exécuté (``runs[0].tool.driver.rules``), identifiant
    = nom du check, nom et description dans la langue du rapport ;
  - un résultat par constat de sévérité non INFO d'un contrôle réalisé
    (statut ok) ; les constats INFO, les contrôles en erreur et les contrôles
    non lancés restent dans les rapports JSON et HTML ;
  - niveaux : CRITICAL/HIGH -> ``error``, MEDIUM -> ``warning``,
    LOW/INFO -> ``note`` ; ``properties.security-severity`` donne un score
    numérique (GitHub l'affiche comme sévérité de sécurité) ;
  - ``partialFingerprints`` stables : empreinte du check, du message et de
    l'URL normalisés, indépendante de l'ordre et de la date de l'audit ;
  - emplacement : l'URL du constat (``artifactLocation.uri``), à défaut la
    cible ;
  - ``runs[0].invocations[0]`` : ``executionSuccessful`` vaut faux quand
    l'audit est incomplet (cible injoignable, audit bloqué, contrôle en
    erreur), et chaque contrôle non réalisé y figure en notification
    (``error`` pour un contrôle en erreur, ``note`` pour un contrôle non
    lancé) : un SARIF sans résultat ne passe pas pour un site sans défaut.

Tout le document passe par ``redact_obj`` avant ``json.dumps`` (masquage des
secrets, comme les autres formats).
"""

import hashlib
import json
import re
from typing import List
from urllib.parse import urlsplit

from wp_security_forsure import PROJECT_URL, TOOL_NAME, __version__
from . import BaseReporter
from ..redact import redact_obj
from ..status import (STATUS_ERROR, STATUS_OK, audit_is_complete, error_label,
                      get_status, ok_results, skip_label)
from ...i18n import t

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = PROJECT_URL

LEVEL_BY_SEVERITY = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
# Score « security-severity » (0 à 10) lu par GitHub Code Scanning :
# >= 9 critique, >= 7 élevée, >= 4 moyenne, sinon faible.
SECURITY_SEVERITY = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "2.0",
    "INFO": "0.0",
}

_SPACES = re.compile(r"\s+")


def _norm(text) -> str:
    return _SPACES.sub(" ", str(text or "")).strip().lower()


def finding_fingerprint(check_name: str, finding: dict) -> str:
    """Empreinte stable d'un constat : check, message et URL normalisés
    (casse, espaces, barre oblique finale de l'URL)."""
    key = "\x1f".join((
        _norm(check_name),
        _norm(finding.get("message")),
        _norm(finding.get("url")).rstrip("/"),
    ))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class SARIFReporter(BaseReporter):
    """Rapport au format SARIF 2.1.0."""

    def _rules(self, results) -> List[dict]:
        rules = []
        for r in results:
            rules.append({
                "id": r.check_name,
                "name": r.check_name,
                "shortDescription": {"text": r.title or r.check_name},
                "fullDescription": {"text": r.description or r.title or r.check_name},
                "helpUri": INFORMATION_URI,
                "defaultConfiguration": {
                    "level": LEVEL_BY_SEVERITY.get(r.severity, "warning")},
                "properties": {
                    "tags": ["security", "wordpress"],
                    "security-severity": SECURITY_SEVERITY.get(r.severity, "5.5"),
                },
            })
        return rules

    def _category(self) -> str:
        """``automationDetails.id`` : catégorie GitHub stable par site
        (« outil/hôte/ », la barre finale signifie : pas d'identifiant
        d'exécution), pour que deux audits du même site se comparent."""
        host = (urlsplit(str(self.target)).hostname or _norm(self.target)
                or "target").lower()
        return f"{TOOL_NAME}/{host}/"

    def _invocation(self) -> dict:
        """Complétude de l'audit et contrôles non réalisés."""
        notes = []
        for r in self.results:
            status = get_status(r)
            if status == STATUS_OK:
                continue
            if status == STATUS_ERROR:
                detail = next((str(f.get("message")) for f in r.findings or []
                               if f.get("message")), "") or error_label(self.lang)
                level = "error"
            else:
                detail = skip_label(r, self.lang)
                level = "note"
            notes.append({
                "level": level,
                "message": {"text": f"{r.check_name}: {detail}"},
                "properties": {"check": r.check_name, "status": status},
            })
        invocation = {"executionSuccessful": audit_is_complete(self.results)}
        if notes:
            invocation["toolExecutionNotifications"] = notes
        return invocation

    def build(self) -> dict:
        """Document SARIF (dictionnaire), avant masquage et sérialisation."""
        done = ok_results(self.results)
        rule_index = {r.check_name: i for i, r in enumerate(done)}
        sarif_results = []
        for r in done:
            for f in r.findings:
                severity = f.get("severity", "INFO")
                if severity == "INFO":
                    continue
                uri = str(f.get("url") or self.target)
                fingerprint = finding_fingerprint(r.check_name, f)
                message = str(f.get("message") or t("sarif.no_message", self.lang))
                evidence = str(f.get("evidence") or "")
                entry = {
                    "ruleId": r.check_name,
                    "ruleIndex": rule_index[r.check_name],
                    "level": LEVEL_BY_SEVERITY.get(severity, "warning"),
                    "message": {"text": message},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri}},
                    }],
                    "partialFingerprints": {
                        "wpSecurityForsureFinding/v1": fingerprint},
                    "properties": {
                        "severity": severity,
                        "confidence": f.get("confidence", "confirmed"),
                        "security-severity": SECURITY_SEVERITY.get(severity, "5.5"),
                    },
                }
                if evidence:
                    entry["properties"]["evidence"] = evidence[:2000]
                scoring = f.get("scoring")
                if isinstance(scoring, dict) and scoring.get("cve_ids"):
                    entry["properties"]["cve_ids"] = list(scoring["cve_ids"])
                kev = f.get("kev") or (scoring.get("kev")
                                       if isinstance(scoring, dict) else None)
                if kev:
                    entry["properties"]["cisa_kev"] = kev
                sarif_results.append(entry)

        return {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [{
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": self._rules(done),
                    },
                },
                "automationDetails": {"id": self._category()},
                "invocations": [self._invocation()],
                "columnKind": "unicodeCodePoints",
                "results": sarif_results,
                "properties": {"target": self.target, "lang": self.lang},
            }],
        }

    def generate(self) -> str:
        # Masquage des secrets sur tout le document, juste avant l'écriture.
        return json.dumps(redact_obj(self.build()), indent=2, ensure_ascii=False)
