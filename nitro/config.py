from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULTS: Dict[str, Any] = {
    "logs_dir": "sample_logs",
    "output_dir": "out",
    "thresholds": {"alert_score": 20, "ban_score": 55},
    "response": {
        "dry_run": True,
        "ban_seconds": 7776000,
        "max_bans_per_run": 25,
        "fail2ban_jail": "nitro-manual",
    },
    "detection": {
        "window_minutes": 60,
        "ssh_fail_threshold": 5,
        "api_auth_fail_threshold": 10,
        "api_429_threshold": 40,
        "enum_404_threshold": 25,
        "sensitive_path_probes": 5,
        "object_enum_threshold": 6,
        "func_probe_threshold": 5,
        "sensitive_flow_threshold": 15,
    },
    "ai": {
        "enabled": False,
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
        "timeout": 60,
        "max_findings": 40,
    },
}


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    cfg = copy.deepcopy(DEFAULTS)
    candidates = [path] if path else ["config/config.json", "config/config.example.json"]
    for cand in candidates:
        if cand and Path(cand).is_file():
            with open(cand, "r", encoding="utf-8") as fh:
                cfg = _merge(cfg, json.load(fh))
            break

    # Environment overrides for the AI layer.
    ai = cfg.setdefault("ai", {})
    env_map = {
        "base_url": ("NITRO_AI_BASE_URL", "SENTINEL_AI_BASE_URL", "OPENAI_BASE_URL"),
        "api_key": ("NITRO_AI_API_KEY", "SENTINEL_AI_API_KEY", "OPENAI_API_KEY"),
        "model": ("NITRO_AI_MODEL", "SENTINEL_AI_MODEL", "OPENAI_MODEL"),
    }
    for field, names in env_map.items():
        for name in names:
            value = os.environ.get(name)
            if value:
                ai[field] = value
                if field == "api_key":
                    ai["enabled"] = True
                break
    return cfg


def write_default_config(dest: str, force: bool = False) -> str:
    target = Path(dest)
    if target.exists() and not force:
        return str(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(DEFAULTS, indent=2) + "\n", encoding="utf-8")
    return str(target)
