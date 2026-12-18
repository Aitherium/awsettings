"""Native ``world_model`` policy domain for ``awsettings``.

Manages local-first World Models v2 (``"AWWM"`` v2 + ``awpredict>=0.3.0``)
posture in ``~/.aither/world-model.json`` with typed schema validation and
atomic writes. Portable posture flags sync across machines while machine-local
URLs (``fast_url``, ``fast_fallback_url``, ``world_model_url``) and tokens
always stay home.

Standalone by contract: uses only Python stdlib + ``awsettings.store``.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any

from .store import CouldNotRunError, read_json, write_json

#: Env override for the local world-model posture JSON file.
WORLD_MODEL_FILE_ENV = "AWSETTINGS_WORLD_MODEL_FILE"

#: Valid enum sets for constrained World Models v2 toggles.
VALID_AGENT_MODES = ("off", "observe", "gate")
VALID_PRETOOL_MODES = ("off", "warn", "card")

#: Typed schema metadata & canonical defaults matching awnix/files/world-model-v2.env.
WORLD_MODEL_SCHEMA: dict[str, dict[str, Any]] = {
    "version": {
        "type": "int",
        "min": 1,
        "max": 10,
        "default": 2,
        "description": "AWWM runtime contract version (2 = H-JEPA / LV-JEPA CVaR / Slot-JEPA)",
    },
    "agent_wm_enabled": {
        "type": "enum",
        "choices": VALID_AGENT_MODES,
        "default": "observe",
        "description": "Agent-loop World Models v2 runtime hook mode (off|observe|gate)",
    },
    "wm_pretool_mode": {
        "type": "enum",
        "choices": VALID_PRETOOL_MODES,
        "default": "warn",
        "description": "awsh hookd PreToolUse CVaR/OOD gate mode (off|warn|card)",
    },
    "wm_tap_enabled": {
        "type": "bool",
        "default": True,
        "description": "Enable non-blocking PostToolUse transition tap",
    },
    "wm_cartridge_refresh_enabled": {
        "type": "bool",
        "default": True,
        "description": "Enable AitherSlumber Phase 7.7 champion-gated cartridge refresh",
    },
    "cvar_alpha": {
        "type": "float",
        "min": 0.01,
        "max": 1.0,
        "default": 0.25,
        "description": "LV-JEPA CVaR lower-tail quantile in (0, 1]",
    },
    "risk_threshold": {
        "type": "float",
        "min": -1000.0,
        "max": 1000.0,
        "default": -0.25,
        "description": "CVaR score floor below which PreToolUse emits a warning or Decision Card",
    },
    "surprise_threshold": {
        "type": "float",
        "min": 0.0,
        "max": 1000.0,
        "default": 1.5,
        "description": "OOD surprise ceiling above which PreToolUse flags anomalous actions",
    },
    "num_modes": {
        "type": "int",
        "min": 1,
        "max": 64,
        "default": 4,
        "description": "Stochastic LV-JEPA rollout branches K per candidate",
    },
    "rollout_horizon": {
        "type": "int",
        "min": 1,
        "max": 64,
        "default": 4,
        "description": "Default imagination rollout horizon H",
    },
    "macro_stride": {
        "type": "int",
        "min": 1,
        "max": 64,
        "default": 8,
        "description": "H-JEPA Level-1 macro-step temporal abstraction stride",
    },
    "fast_timeout_s": {
        "type": "float",
        "min": 0.01,
        "max": 30.0,
        "default": 1.5,
        "description": "HTTP timeout (seconds) for fast-plane AWWM v2 rollouts",
    },
    "fast_url": {
        "type": "url",
        "default": "http://127.0.0.1:8126",
        "description": "Machine-local primary AWWM v2 fast plane URL (stays home)",
    },
    "fast_fallback_url": {
        "type": "url",
        "default": "http://127.0.0.1:8098",
        "description": "Machine-local secondary AWWM v2 fast plane URL (stays home)",
    },
    "world_model_url": {
        "type": "url_optional",
        "default": "",
        "description": "Optional slow/training world-model journal endpoint (stays home)",
    },
}

WORLD_MODEL_KEYS: tuple[str, ...] = tuple(WORLD_MODEL_SCHEMA.keys())


def world_model_config_path(root: Path | None = None) -> Path:
    """Resolve ``~/.aither/world-model.json`` (or ``$AWSETTINGS_WORLD_MODEL_FILE``)."""
    override = (os.environ.get(WORLD_MODEL_FILE_ENV) or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    home = Path(root).expanduser().resolve() if root is not None else Path.home()
    return home / ".aither" / "world-model.json"


def defaults() -> dict[str, Any]:
    """Return a fresh copy of canonical default values for all ``world_model.*`` keys."""
    return {k: spec["default"] for k, spec in WORLD_MODEL_SCHEMA.items()}


def normalize_key(key: str) -> str:
    """Strip an optional ``world_model.`` prefix and validate the key name."""
    k = (key or "").strip()
    if k.startswith("world_model."):
        k = k[len("world_model."):]
    if k not in WORLD_MODEL_SCHEMA:
        raise ValueError(
            f"unknown world_model setting {key!r}; valid keys: "
            + ", ".join(f"world_model.{name}" for name in WORLD_MODEL_KEYS)
        )
    return k


def parse_and_validate(key: str, raw_value: Any) -> Any:
    """Coerce and validate a value against ``WORLD_MODEL_SCHEMA``."""
    k = normalize_key(key)
    spec = WORLD_MODEL_SCHEMA[k]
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
        raise ValueError(
            f"world_model.{k} must be a boolean (true|false), got {raw_value!r}"
        )

    if kind == "int":
        if isinstance(raw_value, bool):
            raise ValueError(
                f"world_model.{k} must be an integer, got boolean {raw_value!r}"
            )
        try:
            val = int(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"world_model.{k} must be an integer, got {raw_value!r}"
            ) from exc
        lo, hi = spec.get("min"), spec.get("max")
        if lo is not None and val < lo:
            raise ValueError(f"world_model.{k} must be >= {lo}, got {val}")
        if hi is not None and val > hi:
            raise ValueError(f"world_model.{k} must be <= {hi}, got {val}")
        return val

    if kind == "float":
        if isinstance(raw_value, bool):
            raise ValueError(
                f"world_model.{k} must be a number, got boolean {raw_value!r}"
            )
        try:
            val = float(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"world_model.{k} must be a number, got {raw_value!r}"
            ) from exc
        if not math.isfinite(val):
            raise ValueError(f"world_model.{k} must be finite, got {raw_value!r}")
        lo, hi = spec.get("min"), spec.get("max")
        if lo is not None and val < lo:
            raise ValueError(f"world_model.{k} must be >= {lo}, got {val}")
        if hi is not None and val > hi:
            raise ValueError(f"world_model.{k} must be <= {hi}, got {val}")
        return val

    if kind == "enum":
        val = str(raw_value).strip().lower()
        choices = spec["choices"]
        if val not in choices:
            raise ValueError(
                f"world_model.{k} must be one of {'|'.join(choices)}, got {raw_value!r}"
            )
        return val

    val = str(raw_value or "").strip()
    if kind == "url_optional" and not val:
        return ""
    if not (val.startswith("http://") or val.startswith("https://")):
        raise ValueError(
            f"world_model.{k} must start with http:// or https://, got {raw_value!r}"
        )
    return val.rstrip("/")


def load_world_model_settings(root: Path | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load effective ``world_model.*`` settings (canonical defaults overlaid with local file)."""
    path = world_model_config_path(root)
    eff = defaults()
    present = False
    if path.is_file():
        try:
            raw = read_json(path)
            present = True
        except CouldNotRunError:
            raw = {}
        for k in WORLD_MODEL_KEYS:
            if k in raw and raw[k] is not None:
                try:
                    eff[k] = parse_and_validate(k, raw[k])
                except ValueError:
                    continue
    return eff, {"path": str(path), "present": present}


def ensure_world_model_defaults(
    root: Path | None = None,
    *,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Initialize or update ``~/.aither/world-model.json`` atomically with validated defaults."""
    path = world_model_config_path(root)
    eff, _meta = load_world_model_settings(root)
    if overrides:
        for k, v in overrides.items():
            norm = normalize_key(k)
            eff[norm] = parse_and_validate(norm, v)
    write_json(path, eff)
    return {"path": str(path), "settings": eff}


def get_world_model_setting(
    key: str,
    root: Path | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Return the effective value for one ``world_model.*`` key."""
    norm = normalize_key(key)
    eff, meta = load_world_model_settings(root)
    return eff[norm], meta


def set_world_model_setting(
    key: str,
    raw_value: Any,
    root: Path | None = None,
) -> dict[str, Any]:
    """Validate and atomically persist one ``world_model.*`` setting."""
    norm = normalize_key(key)
    val = parse_and_validate(norm, raw_value)
    path = world_model_config_path(root)
    eff, _meta = load_world_model_settings(root)
    eff[norm] = val
    write_json(path, eff)
    return {
        "key": f"world_model.{norm}",
        "value": val,
        "path": str(path),
    }


def list_world_model_entries(
    root: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """List all ``world_model.*`` keys with effective values and schema descriptions."""
    eff, meta = load_world_model_settings(root)
    rows = [
        {
            "key": f"world_model.{k}",
            "domain": "world_model",
            "value": eff[k],
            "default": WORLD_MODEL_SCHEMA[k]["default"],
            "description": WORLD_MODEL_SCHEMA[k]["description"],
        }
        for k in WORLD_MODEL_KEYS
    ]
    return rows, meta
