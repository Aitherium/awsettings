"""Native ``os`` tier posture domain for ``awsettings``.

Manages declarative 4-tier OS posture (``homeos`` | ``aitheros`` | ``upriseos``
| ``fairies``) in ``~/.aither/os-tier.json`` with strict schema validation,
alias normalization (``uprizeos`` -> ``upriseos``), and atomic writes.
Portable OS-tier posture flags sync across machines while machine-local paths
and loopback endpoints (``models_root``, ``awzeal_url``) stay home.

Standalone by contract: uses only Python stdlib + ``awsettings.store``.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .store import CouldNotRunError, read_json, write_json

#: Env override for the local OS-tier posture JSON file.
OS_TIER_FILE_ENV = "AWSETTINGS_OS_TIER_FILE"

#: Canonical 4-tier ladder order (HomeOS -> AitherOS -> UpriseOS -> Fairies).
VALID_OS_TIERS: tuple[str, ...] = ("homeos", "aitheros", "upriseos", "fairies")

#: Accepted aliases normalized to canonical tier IDs.
OS_TIER_ALIAS_MAP: dict[str, str] = {
    "homeos": "homeos",
    "home": "homeos",
    "home-os": "homeos",
    "home_os": "homeos",
    "hearth": "homeos",
    "edge": "homeos",
    "tier1": "homeos",
    "tier-1": "homeos",
    "aitheros": "aitheros",
    "aither": "aitheros",
    "aither-os": "aitheros",
    "aither_os": "aitheros",
    "workstation": "aitheros",
    "dev": "aitheros",
    "pro": "aitheros",
    "awdesk": "aitheros",
    "tier2": "aitheros",
    "tier-2": "aitheros",
    "upriseos": "upriseos",
    "uprizeos": "upriseos",
    "uprise": "upriseos",
    "uprize": "upriseos",
    "uprise-os": "upriseos",
    "uprize-os": "upriseos",
    "uprise_os": "upriseos",
    "uprize_os": "upriseos",
    "enterprise": "upriseos",
    "corporate": "upriseos",
    "beadspace": "upriseos",
    "tier3": "upriseos",
    "tier-3": "upriseos",
    "fairies": "fairies",
    "fairies-os": "fairies",
    "fairies_os": "fairies",
    "fairies.space": "fairies",
    "hpc": "fairies",
    "awnix-hpc": "fairies",
    "cluster": "fairies",
    "swarm": "fairies",
    "autonomous-compute": "fairies",
    "tier4": "fairies",
    "tier-4": "fairies",
}

#: Typed schema metadata & canonical defaults for ``os.*`` keys.
OS_TIER_SCHEMA: dict[str, dict[str, Any]] = {
    "version": {
        "type": "int",
        "min": 1,
        "max": 10,
        "default": 1,
        "description": "Declarative OS-tier posture schema version",
    },
    "tier": {
        "type": "tier",
        "choices": VALID_OS_TIERS,
        "default": "aitheros",
        "description": (
            "Active OS tier on this host (homeos|aitheros|upriseos|fairies; "
            "accepts uprizeos alias)"
        ),
    },
    "auto_escalate": {
        "type": "bool",
        "default": True,
        "description": "Allow deterministic upward AitherMesh escalation along the 4-tier ladder",
    },
    "auto_pull_omni": {
        "type": "bool",
        "default": True,
        "description": "Auto-pull the tier's default Omni GGUF + mmproj + audioproj on first boot",
    },
    "require_awseal": {
        "type": "bool",
        "default": True,
        "description": "Fail closed on unsigned or tampered LoRA cartridge bundles",
    },
    "b2_spend_gate": {
        "type": "bool",
        "default": True,
        "description": "Require B2 Decision Card approval before metered Fairies cloud bursts",
    },
    "escalation_target": {
        "type": "nullable_tier",
        "choices": VALID_OS_TIERS,
        "default": None,
        "description": (
            "Optional explicit upward escalation target override (null = ladder default)"
        ),
    },
    "models_root": {
        "type": "path",
        "default": "/srv/aither-models",
        "description": "Machine-local root directory for Omni GGUFs and sealed LoRA cartridges",
    },
    "awzeal_url": {
        "type": "url",
        "default": "http://127.0.0.1:8126",
        "description": "Machine-local awzeal-d inference endpoint (stays home)",
    },
}

OS_TIER_KEYS: tuple[str, ...] = tuple(OS_TIER_SCHEMA.keys())


def os_tier_config_path(root: Path | None = None) -> Path:
    """Resolve ``~/.aither/os-tier.json`` (or ``$AWSETTINGS_OS_TIER_FILE``)."""
    override = (os.environ.get(OS_TIER_FILE_ENV) or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return Path.home() / ".aither" / "os-tier.json"


def defaults() -> dict[str, Any]:
    """Return a fresh copy of canonical defaults for all ``os.*`` keys."""
    return {k: spec["default"] for k, spec in OS_TIER_SCHEMA.items()}


def normalize_tier_value(raw_value: Any) -> str:
    """Normalize an OS tier name/alias into one of ``VALID_OS_TIERS``."""
    val = str(raw_value or "").strip().lower()
    resolved = OS_TIER_ALIAS_MAP.get(val)
    if resolved is None:
        choices = "|".join(VALID_OS_TIERS)
        raise ValueError(f"os.tier must be one of {choices}, got {raw_value!r}")
    return resolved


def normalize_key(key: str) -> str:
    """Strip an optional ``os.`` prefix and validate the key name."""
    k = (key or "").strip()
    if k.startswith("os."):
        k = k[len("os."):]
    if k not in OS_TIER_SCHEMA:
        valid = ", ".join(f"os.{name}" for name in OS_TIER_KEYS)
        raise ValueError(f"unknown os setting {key!r}; valid keys: {valid}")
    return k


def parse_and_validate(key: str, raw_value: Any) -> Any:
    """Coerce and validate a value against ``OS_TIER_SCHEMA``."""
    k = normalize_key(key)
    spec = OS_TIER_SCHEMA[k]
    kind = spec["type"]

    if kind == "bool":
        if isinstance(raw_value, bool):
            return raw_value
        if isinstance(raw_value, str):
            low = raw_value.strip().lower()
            if low in ("true", "1", "yes", "on"):
                return True
            if low in ("false", "0", "no", "off"):
                return False
        raise ValueError(f"os.{k} must be a boolean (true|false), got {raw_value!r}")

    if kind == "int":
        if isinstance(raw_value, bool):
            raise ValueError(f"os.{k} must be an integer, got boolean {raw_value!r}")
        try:
            val = int(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"os.{k} must be an integer, got {raw_value!r}") from exc
        lo, hi = spec.get("min"), spec.get("max")
        if lo is not None and val < lo:
            raise ValueError(f"os.{k} must be >= {lo}, got {val}")
        if hi is not None and val > hi:
            raise ValueError(f"os.{k} must be <= {hi}, got {val}")
        return val

    if kind == "tier":
        return normalize_tier_value(raw_value)

    if kind == "nullable_tier":
        if raw_value is None:
            return None
        s = str(raw_value).strip().lower()
        if not s or s in ("none", "null", "auto", "default"):
            return None
        return normalize_tier_value(s)

    if kind == "url":
        val = str(raw_value or "").strip()
        if not (val.startswith("http://") or val.startswith("https://")):
            raise ValueError(
                f"os.{k} must start with http:// or https://, got {raw_value!r}"
            )
        return val.rstrip("/")

    # path
    val = str(raw_value or "").strip()
    if not val or "\n" in val or "\r" in val or "\x00" in val:
        raise ValueError(f"os.{k} must be a non-empty single-line path, got {raw_value!r}")
    return val


def load_os_settings(root: Path | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load effective ``os.*`` settings (canonical defaults overlaid with local file)."""
    path = os_tier_config_path(root)
    eff = defaults()
    present = False
    if path.is_file():
        try:
            raw = read_json(path)
            present = True
        except CouldNotRunError:
            raw = {}
        for k in OS_TIER_KEYS:
            if k in raw:
                try:
                    eff[k] = parse_and_validate(k, raw[k])
                except ValueError:
                    continue
    return eff, {"path": str(path), "present": present}


def ensure_os_defaults(
    root: Path | None = None,
    *,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Initialize or update ``~/.aither/os-tier.json`` atomically with validated defaults."""
    path = os_tier_config_path(root)
    eff, _meta = load_os_settings(root)
    if overrides:
        for k, v in overrides.items():
            norm = normalize_key(k)
            eff[norm] = parse_and_validate(norm, v)
    write_json(path, eff)
    return {"path": str(path), "settings": eff}


def get_os_setting(
    key: str,
    root: Path | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Return the effective value for one ``os.*`` key."""
    norm = normalize_key(key)
    eff, meta = load_os_settings(root)
    return eff[norm], meta


def set_os_setting(
    key: str,
    raw_value: Any,
    root: Path | None = None,
) -> dict[str, Any]:
    """Validate and atomically persist one ``os.*`` setting."""
    norm = normalize_key(key)
    val = parse_and_validate(norm, raw_value)
    path = os_tier_config_path(root)
    eff, _meta = load_os_settings(root)
    eff[norm] = val
    write_json(path, eff)
    return {
        "key": f"os.{norm}",
        "value": val,
        "path": str(path),
    }


def list_os_entries(
    root: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """List all ``os.*`` keys with effective values and schema descriptions."""
    eff, meta = load_os_settings(root)
    rows = [
        {
            "key": f"os.{k}",
            "domain": "os",
            "value": eff[k],
            "default": OS_TIER_SCHEMA[k]["default"],
            "description": OS_TIER_SCHEMA[k]["description"],
        }
        for k in OS_TIER_KEYS
    ]
    return rows, meta
