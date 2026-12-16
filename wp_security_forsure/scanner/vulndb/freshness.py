"""Fraîcheur des données de vulnérabilités : source des CVE, date des fiches
en cache utilisées, âge du snapshot EPSS et date de l'instantané CISA KEV.
Produit par vulnerability_scan, lu par les reporters JSON, HTML et terminal
(structure unique). Les libellés sont produits en anglais par défaut ;
``localized(sources, lang)`` les recalcule dans la langue du rapport à partir
des champs structurés."""

import time
from datetime import datetime, timezone
from typing import Iterable, Optional

from ...i18n import t
from .kev import KEV_SOURCE

CVE_SOURCE = "wpvulnerability.net"
EPSS_ABSENT_LABEL = t("fresh.epss_absent")
EPSS_NOT_USED_LABEL = t("fresh.epss_not_used")
KEV_ABSENT_LABEL = t("fresh.kev_absent")
KEV_NOT_USED_LABEL = t("fresh.kev_not_used")


def _iso(ts: Optional[int]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(int(ts), timezone.utc).isoformat(timespec="seconds")


def _day(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).date().isoformat()


def _cve_label(count: int, first: Optional[str], last: Optional[str],
               stale: int, missing: int, lang=None, consulted: bool = True) -> str:
    if not consulted:
        return t("fresh.cve_not_run", lang, source=CVE_SOURCE)
    if not count:
        label = t("fresh.cve_none", lang, source=CVE_SOURCE)
    elif not first:
        label = t("fresh.cve_nodate", lang, source=CVE_SOURCE, count=count)
    elif first == last:
        label = t("fresh.cve_on", lang, source=CVE_SOURCE, count=count, day=first)
    else:
        label = t("fresh.cve_between", lang, source=CVE_SOURCE, count=count,
                  first=first, last=last)
    if stale:
        label += t("fresh.cve_stale", lang, count=stale)
    if missing:
        label += t("fresh.cve_missing", lang, count=missing)
    return label


def cve_section(entries: Iterable[dict], missing: int = 0, lang=None) -> dict:
    """`entries` : fiches consultées {type, slug, fetched_at (epoch|None), stale}."""
    entries = list(entries)
    stamps = [e["fetched_at"] for e in entries if e.get("fetched_at") is not None]
    stale = sum(1 for e in entries if e.get("stale"))
    first = _day(min(stamps)) if stamps else None
    last = _day(max(stamps)) if stamps else None
    label = _cve_label(len(entries), first, last, stale, missing, lang)
    return {
        "source": CVE_SOURCE,
        "entries": [{"type": e.get("type"), "slug": e.get("slug"),
                     "fetched_at": _iso(e.get("fetched_at")),
                     "stale": bool(e.get("stale"))} for e in entries],
        "oldest_fetched_at": _iso(min(stamps)) if stamps else None,
        "newest_fetched_at": _iso(max(stamps)) if stamps else None,
        "stale_count": stale,
        "missing_count": missing,
        "consulted": True,
        "label": label,
    }


def _epss_label(present, day: Optional[str], age, lang=None) -> str:
    if present is None:
        return t("fresh.epss_not_used", lang)
    if not present:
        return t("fresh.epss_absent", lang)
    if day is None:
        return t("fresh.epss_nodate", lang)
    return t("fresh.epss_on", lang, day=day, age=age)


def _kev_label(present, day: Optional[str], age, version, lang=None) -> str:
    if present is None:
        return t("fresh.kev_not_used", lang)
    if not present:
        return t("fresh.kev_absent", lang)
    if day is None:
        return t("fresh.kev_nodate", lang)
    suffix = t("fresh.kev_version", lang, version=version) if version else ""
    return t("fresh.kev_on", lang, day=day, age=age, version=suffix)


def epss_section(index, now: Optional[float] = None, lang=None) -> dict:
    """État du snapshot EPSS utilisé (`index` None = non consulté)."""
    if index is None:
        return {"present": None, "snapshot_date": None, "age_days": None,
                "date_source": None, "label": _epss_label(None, None, None, lang)}
    if not getattr(index, "present", False):
        return {"present": False, "snapshot_date": None, "age_days": None,
                "date_source": None, "label": _epss_label(False, None, None, lang)}
    date = getattr(index, "snapshot_date", None)
    age = None
    if date is not None:
        today = datetime.fromtimestamp(now if now is not None else time.time(),
                                       timezone.utc).date()
        age = (today - date).days
    label = _epss_label(True, date.isoformat() if date else None, age, lang)
    return {"present": True,
            "snapshot_date": date.isoformat() if date else None,
            "age_days": age,
            "date_source": getattr(index, "date_source", None),
            "label": label}


def kev_section(index, now: Optional[float] = None, lang=None) -> dict:
    """État de l'instantané CISA KEV utilisé (`index` None = non consulté)."""
    empty = {"source": KEV_SOURCE, "present": None, "catalog_version": None,
             "snapshot_date": None, "age_days": None, "date_source": None,
             "entries": None}
    if index is None:
        return dict(empty, label=_kev_label(None, None, None, None, lang))
    if not getattr(index, "present", False):
        return dict(empty, present=False,
                    label=_kev_label(False, None, None, None, lang))
    snap = getattr(index, "snapshot_date", None)
    age = None
    if snap is not None:
        today = datetime.fromtimestamp(now if now is not None else time.time(),
                                       timezone.utc).date()
        age = (today - snap).days
    version = getattr(index, "catalog_version", None)
    label = _kev_label(True, snap.isoformat() if snap else None, age, version, lang)
    return dict(empty, present=True, catalog_version=version,
                snapshot_date=snap.isoformat() if snap else None,
                age_days=age, date_source=getattr(index, "date_source", None),
                entries=getattr(index, "count", None), label=label)


def build(entries, epss_index, now: Optional[float] = None, missing: int = 0,
          kev_index=None) -> dict:
    return {"cve": cve_section(entries, missing=missing),
            "epss": epss_section(epss_index, now),
            "kev": kev_section(kev_index, now)}


def not_consulted(lang=None) -> dict:
    """Valeur par défaut quand vulnerability_scan n'a pas tourné."""
    cve = cve_section([], lang=lang)
    cve["consulted"] = False
    cve["label"] = _cve_label(0, None, None, 0, 0, lang, consulted=False)
    return {"cve": cve, "epss": epss_section(None, lang=lang),
            "kev": kev_section(None, lang=lang)}


def localized(sources: dict, lang=None) -> dict:
    """Copie de ``sources`` dont les libellés sont recalculés dans ``lang`` à
    partir des champs structurés (les données ne changent pas)."""
    out = {k: dict(v) if isinstance(v, dict) else v for k, v in (sources or {}).items()}
    cve = out.get("cve")
    if isinstance(cve, dict):
        days = sorted(str(e.get("fetched_at"))[:10]
                      for e in cve.get("entries") or [] if e.get("fetched_at"))
        cve["label"] = _cve_label(
            len(cve.get("entries") or []), days[0] if days else None,
            days[-1] if days else None, int(cve.get("stale_count") or 0),
            int(cve.get("missing_count") or 0), lang,
            consulted=cve.get("consulted", True) is not False)
    epss = out.get("epss")
    if isinstance(epss, dict):
        epss["label"] = _epss_label(epss.get("present"), epss.get("snapshot_date"),
                                    epss.get("age_days"), lang)
    kev = out.get("kev")
    if isinstance(kev, dict):
        kev["label"] = _kev_label(kev.get("present"), kev.get("snapshot_date"),
                                  kev.get("age_days"), kev.get("catalog_version"),
                                  lang)
    return out


def from_results(results, lang=None) -> dict:
    """Données de fraîcheur portées par un résultat (vulnerability_scan),
    libellés dans la langue ``lang`` (anglais par défaut)."""
    for r in results or []:
        ds = getattr(r, "data_sources", None)
        if ds:
            return localized(ds, lang)
    return not_consulted(lang)
