"""MITRE ATT&CK technique lookup via the public mitre-explorer.org API.

Nitro already maps every detection code to a MITRE ATT&CK tactic/technique
string (see sensors.taxonomy).  This module fetches the *full* technique
record (description, platforms, mitigations, detection guidance, ...) from
the MITRE ATT&CK knowledge base so the console can show details instead of
just the one-line code.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

USER_AGENT = "Nitro/0.2 (+defensive security console)"
TIMEOUT = 12
CACHE_SECONDS = 7 * 24 * 3600  # one week; MITRE data changes a few times a year
ERROR_CACHE_SECONDS = 300  # 5 minutes for transient failures

# In-memory cache: technique_id -> (timestamp, payload)
_CACHE: Dict[str, tuple] = {}

TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")


def technique_id_from_text(text: str) -> Optional[str]:
    """Extract a MITRE technique id (e.g. T1190, T1595.002) from a string."""
    if not text:
        return None
    m = TECHNIQUE_RE.search(str(text))
    return m.group(1) if m else None


def _get(url: str, timeout: int = TIMEOUT) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        exc.close()
        raise


def fetch_technique(technique_id: str) -> Dict[str, Any]:
    """Fetch and cache a technique record.  Returns a normalised dict."""
    technique_id = (technique_id or "").strip().upper()
    if not technique_id:
        return {"available": False, "error": "No technique ID given."}

    cached = _CACHE.get(technique_id)
    if cached:
        age = time.time() - cached[0]
        ttl = ERROR_CACHE_SECONDS if not cached[1].get('available') else CACHE_SECONDS
        if age < ttl:
            return cached[1]

    url = f"https://mitre-explorer.org/api/v1/techniques/{technique_id}"
    try:
        raw = json.loads(_get(url).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        result = {"available": False, "error": f"MITRE API error {code}.",
                  "technique_id": technique_id}
        _CACHE[technique_id] = (time.time(), result)
        return result
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        result = {"available": False, "error": f"MITRE API unreachable ({type(exc).__name__}).",
                  "technique_id": technique_id}
        _CACHE[technique_id] = (time.time(), result)
        return result

    mitigations = []
    for m in (raw.get("mitigations") or [])[:12]:
        mitigations.append({
            "id": m.get("attackId", ""),
            "name": m.get("name", ""),
            "description": (m.get("description") or "")[:400],
        })

    groups = []
    for g in (raw.get("groups") or [])[:10]:
        groups.append({
            "id": g.get("attackId", ""),
            "name": g.get("name", ""),
        })

    software = []
    for s in (raw.get("software") or [])[:10]:
        software.append({
            "id": s.get("attackId", ""),
            "name": s.get("name", ""),
        })

    result = {
        "available": True,
        "technique_id": raw.get("attackId", technique_id),
        "name": raw.get("name", ""),
        "description": (raw.get("description") or "")[:1500],
        "url": raw.get("url", f"https://attack.mitre.org/techniques/{technique_id}"),
        "tactics": raw.get("tactics") or [],
        "platforms": raw.get("platforms") or [],
        "is_subtechnique": bool(raw.get("isSubtechnique")),
        "is_revoked": bool(raw.get("isRevoked")),
        "is_deprecated": bool(raw.get("isDeprecated")),
        "domain": raw.get("domain", "enterprise-attack"),
        "detection": (raw.get("detection") or "")[:600],
        "mitigations": mitigations,
        "groups": groups,
        "software": software,
        "sub_techniques": (raw.get("sub_techniques") or [])[:20],
        "data_components": (raw.get("dataComponents") or [])[:12],
        "checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _CACHE[technique_id] = (time.time(), result)
    return result


def technique_for_code(code: str) -> Dict[str, Any]:
    """Look up MITRE details for a Nitro detection code."""
    try:
        from ..sensors import taxonomy
    except Exception:
        taxonomy = None
    mitre_text = ""
    if taxonomy is not None:
        try:
            mitre_text = taxonomy.mitre_text(code) or ""
        except Exception:
            mitre_text = ""
    tid = technique_id_from_text(mitre_text)
    if not tid:
        return {"available": False, "error": "No MITRE technique mapped for this code.",
                "technique_id": None}
    result = fetch_technique(tid)
    result["nitro_code"] = code
    result["mitre_text"] = mitre_text
    return result


def technique_for_text(text: str) -> Dict[str, Any]:
    """Look up MITRE details given any text containing a technique id."""
    tid = technique_id_from_text(text)
    if not tid:
        return {"available": False, "error": "No MITRE technique id found in text.",
                "technique_id": None}
    return fetch_technique(tid)
