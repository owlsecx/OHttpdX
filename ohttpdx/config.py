from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OHttpdX"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "min_severity":    "low",
    "fail_on":         "high",
    "follow_includes": True,
    "max_include_depth": 12,
    "check_file_perms": True,
    "hsts_min_age":    15552000,
    "max_body_mb":     100,
    "show_pass":       False,
    "save_dir":        str(_APP_DIR),
    "clipboard":       True,
    "last_root":       "",
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
