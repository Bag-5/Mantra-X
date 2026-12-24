"""VirusTotal threat-intelligence enrichment for domains found in an e-mail."""
from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from typing import Any
from urllib.parse import quote

import httpx

from . import db
from .config import settings

logger = logging.getLogger("mantra_x.threat_intel")

# Free public VirusTotal keys allow about 4 lookups per minute.
_WINDOW_SECONDS = 60.0
_MAX_CALLS_PER_WINDOW = 4
_recent_calls: deque[float] = deque()


def _can_call() -> bool:
    now = time.monotonic()
    while _recent_calls and now - _recent_calls[0] > _WINDOW_SECONDS:
        _recent_calls.popleft()
    return len(_recent_calls) < _MAX_CALLS_PER_WINDOW


def _record_call() -> None:
    _recent_calls.append(time.monotonic())


def _unavailable(domain: str, detail: str) -> dict[str, Any]:
    return {
        "domain": domain, "status": "unavailable", "malicious": 0, "suspicious": 0,
        "harmless": 0, "undetected": 0, "reputation": None, "categories": [],
        "source": "none", "detail": detail,
    }


def _parse_report(domain: str, payload: dict[str, Any], source: str) -> dict[str, Any]:
    attrs = ((payload.get("data") or {}).get("attributes")) or {}
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    if malicious > 0:
        status = "malicious"
    elif suspicious > 0:
        status = "suspicious"
    elif harmless + undetected > 0:
        status = "clean"
    else:
        status = "unknown"
    categories_raw = attrs.get("categories") or {}
    categories = sorted({str(v) for v in categories_raw.values() if v})[:4]
    reputation = attrs.get("reputation")
    return {
        "domain": domain,
        "status": status,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "reputation": int(reputation) if isinstance(reputation, (int, float)) else None,
        "categories": categories,
        "source": source,
        "detail": "",
    }


async def _lookup_domain(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    cached = db.get_vt_cache(domain, settings.virustotal_cache_ttl_hours)
    if cached is not None:
        return _parse_report(domain, cached, "cache")

    if not settings.virustotal_api_key:
        return _unavailable(domain, "VirusTotal API key not configured")

    if not _can_call():
        return _unavailable(domain, "VirusTotal free-tier rate window reached; try again in a minute")

    _record_call()
    url = f"{settings.virustotal_base_url}/domains/{quote(domain)}"
    headers = {"x-apikey": settings.virustotal_api_key, "Accept": "application/json"}
    try:
        resp = await client.get(url, headers=headers, timeout=settings.virustotal_timeout)
    except httpx.TimeoutException:
        return _unavailable(domain, "VirusTotal request timed out")
    except httpx.HTTPError as exc:
        logger.warning("VirusTotal request failed for %s: %s", domain, exc)
        return _unavailable(domain, "VirusTotal could not be reached")

    if resp.status_code == 200:
        payload = resp.json()
        db.set_vt_cache(domain, payload)
        return _parse_report(domain, payload, "live")
    if resp.status_code == 404:
        # Unknown to VirusTotal: remember briefly so we don't burn quota re-asking.
        payload = {"data": {"attributes": {"last_analysis_stats": {}, "reputation": None}}}
        db.set_vt_cache(domain, payload)
        result = _parse_report(domain, payload, "live")
        result["detail"] = "Domain is not in VirusTotal's dataset"
        return result
    if resp.status_code == 429:
        return _unavailable(domain, "VirusTotal rate limit reached (HTTP 429)")
    if resp.status_code == 401:
        return _unavailable(domain, "VirusTotal rejected the API key (HTTP 401)")
    return _unavailable(domain, f"VirusTotal returned HTTP {resp.status_code}")


async def check_domains(domains: list[str]) -> dict[str, Any]:
    """Look up a handful of domains and return a ThreatIntel-shaped dict."""
    if not domains:
        return {
            "available": bool(settings.virustotal_api_key), "checked": [], "flagged_count": 0,
            "note": "No external domains found in this e-mail.",
        }
    if not settings.virustotal_api_key:
        return {
            "available": False, "checked": [], "flagged_count": 0,
            "note": "VirusTotal API key is not configured.",
        }

    async with httpx.AsyncClient() as client:
        results = await asyncio.gather(*(_lookup_domain(client, d) for d in domains))

    flagged = sum(1 for r in results if r["status"] in ("malicious", "suspicious"))
    live = sum(1 for r in results if r["source"] == "live")
    cached = sum(1 for r in results if r["source"] == "cache")
    unavailable = sum(1 for r in results if r["status"] == "unavailable")

    parts = [f"{len(results)} domain(s) checked"]
    if flagged:
        parts.append(f"{flagged} flagged")
    if cached:
        parts.append(f"{cached} from cache")
    if unavailable:
        parts.append(f"{unavailable} unavailable")
    return {
        "available": True,
        "checked": results,
        "flagged_count": flagged,
        "note": "VirusTotal: " + ", ".join(parts) + ".",
    }
