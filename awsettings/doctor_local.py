"""Local doctor hook for ``awsettings doctor`` (imported by generated ``_doctor.py``).

Surfaces live Proton Pass / Proton Drive / SoD / PAT health inside the stack
doctor without hand-editing the generated ``_doctor.py`` file.
"""
from __future__ import annotations

from typing import List, Tuple


def _doctor_local() -> List[str]:
    """Return concise display lines describing local Proton domain posture."""
    from .proton import proton_doctor

    try:
        rep = proton_doctor()
    except Exception as exc:  # noqa: BLE001 - a doctor reports, never raises
        return [f"proton     could not check: {type(exc).__name__}: {exc}"]

    det = rep["details"]
    pc = det["pass_cli"]
    pd = det["proton_drive"]
    cs = det["credentials_store"]
    pats = det["pats"]
    sod = det["vault_separation"]
    cfg = det["config"]
    settings = det["settings"]

    opted_in = bool(settings.get("rke004_enabled") or settings.get("sk004_enabled"))
    any_present = bool(pc["installed"] or pd["installed"] or cfg["present"] or opted_in)
    if not any_present:
        return ["proton     not configured (pass-cli / proton-drive absent)"]

    parts: list[str] = []
    if pc["installed"]:
        acct = pc["email"] or pc["username"] or "unauth"
        parts.append(f"pass-cli {pc['version'] or '?'} ({acct})")
    else:
        parts.append("pass-cli missing")
    if pd["installed"]:
        parts.append(f"proton-drive {pd['version'] or '?'}")
    else:
        parts.append("proton-drive missing")
    if cs["pass_installed"]:
        parts.append(f"pass {cs['pass_version'] or '?'}")
    if pats["probed"] and pats["count"] > 0 and pats["nearest_expiry_days"] is not None:
        parts.append(f"PAT {pats['nearest_pat_name']} {pats['nearest_expiry_days']}d")
    parts.append("SoD ok" if sod["ok"] else "SoD FAIL")

    state = rep["status"]
    lines = [f"proton     {state:<4}  " + ", ".join(parts)]
    for err in rep["errors"]:
        lines.append(f"           FAIL: {err}")
    for warn in rep["warnings"]:
        lines.append(f"           WARN: {warn}")
    return lines


def _doctor_local_verdict() -> Tuple[List[str], List[str]]:
    """Fold hard Proton config / SoD / expired-PAT / opted-in failures into exit code."""
    from .proton import proton_doctor

    problems: List[str] = []
    unjudged: List[str] = []
    try:
        rep = proton_doctor()
    except Exception as exc:  # noqa: BLE001
        return [], [f"proton doctor raised {type(exc).__name__}: {exc}"]

    det = rep["details"]
    cfg_errors = det["config"]["errors"]
    if cfg_errors:
        problems.extend(f"proton config: {err}" for err in cfg_errors)
    if not det["vault_separation"]["ok"]:
        msg = f"proton: {det['vault_separation']['detail']}"
        if msg not in problems:
            problems.append(msg)
    if det["pats"]["expired"]:
        problems.append(
            f"proton: PAT {det['pats']['nearest_pat_name']!r} is expired "
            f"({det['pats']['nearest_expiry_days']}d)"
        )

    settings = det["settings"]
    opted_in = bool(settings.get("rke004_enabled") or settings.get("sk004_enabled"))
    if opted_in:
        for err in rep["errors"]:
            entry = f"proton: {err}"
            if entry not in problems:
                problems.append(entry)

    return problems, unjudged
