from __future__ import annotations

from typing import Dict, List, Tuple

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

# SARIF level + GitHub "security-severity" score for each severity
_SEV_SARIF: Dict[str, Tuple[str, str]] = {
    "critical": ("error", "9.5"), "high": ("error", "7.5"),
    "medium": ("warning", "5.5"), "low": ("note", "3.0"),
    "info": ("note", "0.0"), "pass": ("none", "0.0"),
}

OWASP: Dict[str, str] = {
    "A01": "A01:2021-Broken Access Control",
    "A02": "A02:2021-Cryptographic Failures",
    "A03": "A03:2021-Injection",
    "A04": "A04:2021-Insecure Design",
    "A05": "A05:2021-Security Misconfiguration",
    "A07": "A07:2021-Identification and Authentication Failures",
    "A09": "A09:2021-Security Logging and Monitoring Failures",
    "A10": "A10:2021-Server-Side Request Forgery",
}

SERVERS: Tuple[str, ...] = ("apache", "nginx", "caddy")

def sev_rank(sev: str) -> int:
    return _SEV_RANK.get((sev or "info").lower(), _SEV_RANK["info"])

def sev_at_least(sev: str, threshold: str) -> bool:
    """True when `sev` is as severe as or more severe than `threshold`."""
    return sev_rank(sev) <= sev_rank(threshold)

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
