"""Native ``microsec`` policy domain for ``awsettings``.

Manages local-first MicroSec Autonomous SOC policy settings (``~/.aither/microsec.json``)
and syncs cleanly with the multi-tenant AitherThreatFeed policy endpoint
(``GET/PUT /api/v1/microsec/tenants/{tenant_id}[/policy]``), falling back gracefully to
local atomic persistence whenever the service is unreachable.

Standalone by contract: uses only Python stdlib + ``awsettings.store``.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .store import read_json, write_json

#: Env override for the local microsec policy JSON file.
MICROSEC_FILE_ENV = "AWSETTINGS_MICROSEC_FILE"

#: Valid enum sets for constrained policy fields.
VALID_MODES = frozenset({"shadow", "enforce"})
VALID_LLM_TIER_POLICIES = frozenset({"sovereign_local", "byok", "metered"})

#: Policy fields synced directly to PUT /api/v1/microsec/tenants/{tenant_id}/policy.
REMOTE_POLICY_KEYS = frozenset({
    "enabled",
    "mode",
    "auto_deploy",
    "cadence_hours",
    "require_approval_for_prod",
    "llm_tier_policy",
})

#: Schema metadata & defaults (matching the :8240 multi-tenant policy contract).
MICROSEC_SCHEMA: dict[str, dict[str, Any]] = {
    "enabled": {
        "type": "bool",
        "default": True,
        "description": "Enable Autonomous MicroSec SOC sweeps for this tenant",
    },
    "mode": {
        "type": "enum",
        "choices": ("shadow", "enforce"),
        "default": "enforce",
        "description": "Rule enforcement mode (shadow|enforce)",
    },
    "auto_deploy": {
        "type": "bool",
        "default": True,
        "description": "Automatically roll out verified patches to allowed non-prod rings",
    },
    "cadence_hours": {
        "type": "int",
        "min": 1,
        "max": 168,
        "default": 3,
        "description": "Scheduled SOC sweep interval in hours",
    },
    "require_approval_for_prod": {
        "type": "bool",
        "default": True,
        "description": "Fail closed on prod/enforce rollouts without an explicit approval decision",
    },
    "llm_tier_policy": {
        "type": "enum",
        "choices": ("sovereign_local", "byok", "metered"),
        "default": "sovereign_local",
        "description": "Tier-2 LLM synthesis routing policy (sovereign_local|byok|metered)",
    },
    "tenant_id": {
        "type": "str",
        "default": "tnt_aitherium",
        "description": "Target tenant identifier for multi-tenant SOC policy sync",
    },
    "threat_feed_url": {
        "type": "str",
        "default": "http://127.0.0.1:8240",
        "description": "Machine-local AitherThreatFeed base URL (stays home, never synced)",
    },
}

MICROSEC_KEYS: tuple[str, ...] = tuple(MICROSEC_SCHEMA.keys())


def microsec_config_path(root: Path | None = None) -> Path:
    """Resolve ``~/.aither/microsec.json`` (or ``$AWSETTINGS_MICROSEC_FILE``)."""
    override = (os.environ.get(MICROSEC_FILE_ENV) or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return Path.home() / ".aither" / "microsec.json"


def defaults() -> dict[str, Any]:
    """Return a fresh copy of canonical default values for all ``microsec.*`` keys."""
    return {k: spec["default"] for k, spec in MICROSEC_SCHEMA.items()}


def normalize_key(key: str) -> str:
    """Strip an optional ``microsec.`` prefix and validate the key name."""
    k = (key or "").strip()
    if k.startswith("microsec."):
        k = k[len("microsec."):]
    if k not in MICROSEC_SCHEMA:
        raise ValueError(
            f"unknown microsec setting {key!r}; valid keys: "
            + ", ".join(f"microsec.{name}" for name in MICROSEC_KEYS)
        )
    return k


def parse_and_validate(key: str, raw_value: Any) -> Any:
    """Coerce and validate a value against ``MICROSEC_SCHEMA``."""
    k = normalize_key(key)
    spec = MICROSEC_SCHEMA[k]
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
        raise ValueError(f"microsec.{k} must be a boolean (true|false), got {raw_value!r}")

    if kind == "int":
        if isinstance(raw_value, bool):
            raise ValueError(f"microsec.{k} must be an integer, got boolean {raw_value!r}")
        try:
            val = int(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"microsec.{k} must be an integer, got {raw_value!r}") from exc
        lo = spec.get("min")
        hi = spec.get("max")
        if lo is not None and val < lo:
            raise ValueError(f"microsec.{k} must be >= {lo}, got {val}")
        if hi is not None and val > hi:
            raise ValueError(f"microsec.{k} must be <= {hi}, got {val}")
        return val

    if kind == "enum":
        val = str(raw_value).strip().lower()
        choices = spec["choices"]
        if val not in choices:
            raise ValueError(
                f"microsec.{k} must be one of {'|'.join(choices)}, got {raw_value!r}"
            )
        return val

    # str
    val = str(raw_value).strip()
    if not val:
        raise ValueError(f"microsec.{k} must be a non-empty string")
    if k == "threat_feed_url":
        if not (val.startswith("http://") or val.startswith("https://")):
            raise ValueError(
                f"microsec.{k} must start with http:// or https://, got {raw_value!r}"
            )
        val = val.rstrip("/")
    return val


def _http_json(
    method: str,
    url: str,
    *,
    tenant_id: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 2.0,
) -> tuple[bool, int, dict[str, Any], str]:
    """Perform a short-timeout stdlib JSON HTTP request. Never raises."""
    headers = {
        "Accept": "application/json",
        "User-Agent": "awsettings-microsec/1.0",
        "X-Tenant-ID": tenant_id,
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    token = (os.environ.get("AITHER_INTERNAL_TOKEN") or "").strip()
    if token:
        headers["X-Aither-Internal-Token"] = token
    secret = (os.environ.get("AITHER_INTERNAL_SECRET") or "").strip()
    if secret:
        headers["X-Aither-Internal-Secret"] = secret

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            ok = 200 <= int(resp.status) < 300
            return ok, int(resp.status), parsed if isinstance(parsed, dict) else {}, ""
    except urllib.error.HTTPError as exc:
        body_text = ""
        try:
            body_text = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        return False, int(exc.code), {}, f"HTTP {exc.code}: {body_text or exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return False, 0, {}, f"{type(exc).__name__}: {exc}"


def _fetch_remote_tenant(
    base_url: str, tenant_id: str, *, timeout: float = 2.0
) -> tuple[bool, dict[str, Any], str]:
    url = f"{base_url.rstrip('/')}/api/v1/microsec/tenants/{tenant_id}"
    ok, _code, body, err = _http_json("GET", url, tenant_id=tenant_id, timeout=timeout)
    if not ok:
        return False, {}, err
    tenant_obj = body.get("tenant") if isinstance(body.get("tenant"), dict) else body
    if not isinstance(tenant_obj, dict):
        return False, {}, "unexpected tenant payload shape"
    return True, tenant_obj, ""


def _push_remote_policy(
    base_url: str,
    tenant_id: str,
    policy: dict[str, Any],
    *,
    timeout: float = 2.0,
) -> tuple[bool, dict[str, Any], str]:
    url = f"{base_url.rstrip('/')}/api/v1/microsec/tenants/{tenant_id}/policy"
    ok, _code, body, err = _http_json(
        "PUT", url, tenant_id=tenant_id, payload=policy, timeout=timeout
    )
    return ok, body, err


def load_microsec_settings(
    *,
    path: Path | None = None,
    sync_remote: bool = True,
    timeout: float = 2.0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return ``(effective_settings, meta)`` merging defaults, local file, and live :8240.

    Gracefully falls back to local persisted values + defaults when :8240 is unreachable.
    """
    target = path or microsec_config_path()
    local_raw = read_json(target) if target.is_file() else {}
    effective = defaults()
    for k in MICROSEC_KEYS:
        if k in local_raw and local_raw[k] is not None:
            try:
                effective[k] = parse_and_validate(k, local_raw[k])
            except ValueError:
                pass

    meta: dict[str, Any] = {
        "path": str(target),
        "file_present": target.is_file(),
        "remote_synced": False,
        "remote_url": f"{effective['threat_feed_url'].rstrip('/')}/api/v1/microsec/tenants/{effective['tenant_id']}",
        "remote_error": "",
    }

    if sync_remote and os.environ.get("AWSETTINGS_MICROSEC_OFFLINE", "").strip() not in ("1", "true", "yes"):
        ok, tenant_obj, err = _fetch_remote_tenant(
            effective["threat_feed_url"], effective["tenant_id"], timeout=timeout
        )
        if ok:
            meta["remote_synced"] = True
            for rk in REMOTE_POLICY_KEYS:
                if rk in tenant_obj and tenant_obj[rk] is not None:
                    try:
                        effective[rk] = parse_and_validate(rk, tenant_obj[rk])
                    except ValueError:
                        pass
        else:
            meta["remote_error"] = err

    return effective, meta


def get_microsec_setting(
    key: str,
    *,
    path: Path | None = None,
    sync_remote: bool = True,
    timeout: float = 2.0,
) -> tuple[Any, dict[str, Any]]:
    """Read one ``microsec.*`` setting (syncing from :8240 when reachable)."""
    k = normalize_key(key)
    effective, meta = load_microsec_settings(
        path=path, sync_remote=sync_remote, timeout=timeout
    )
    return effective[k], meta


def set_microsec_setting(
    key: str,
    raw_value: Any,
    *,
    path: Path | None = None,
    sync_remote: bool = True,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Validate, atomically persist locally, and sync a ``microsec.*`` setting to :8240."""
    k = normalize_key(key)
    val = parse_and_validate(k, raw_value)
    target = path or microsec_config_path()

    local_raw = read_json(target) if target.is_file() else {}
    doc = defaults()
    for existing_k in MICROSEC_KEYS:
        if existing_k in local_raw and local_raw[existing_k] is not None:
            try:
                doc[existing_k] = parse_and_validate(existing_k, local_raw[existing_k])
            except ValueError:
                pass
    doc[k] = val
    persisted = {"version": 1, **doc}
    write_json(target, persisted)

    remote_synced = False
    remote_error = ""
    if (
        sync_remote
        and k in REMOTE_POLICY_KEYS
        and os.environ.get("AWSETTINGS_MICROSEC_OFFLINE", "").strip() not in ("1", "true", "yes")
    ):
        policy_payload = {pk: doc[pk] for pk in sorted(REMOTE_POLICY_KEYS)}
        remote_synced, _body, remote_error = _push_remote_policy(
            doc["threat_feed_url"], doc["tenant_id"], policy_payload, timeout=timeout
        )

    return {
        "key": f"microsec.{k}",
        "value": val,
        "path": str(target),
        "remote_synced": remote_synced,
        "remote_error": remote_error,
        "settings": doc,
    }


def list_microsec_entries(
    *,
    path: Path | None = None,
    sync_remote: bool = True,
    timeout: float = 2.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return structured ``microsec.*`` key-value rows for ``awsettings list``."""
    effective, meta = load_microsec_settings(
        path=path, sync_remote=sync_remote, timeout=timeout
    )
    rows = []
    for k in MICROSEC_KEYS:
        spec = MICROSEC_SCHEMA[k]
        rows.append({
            "key": f"microsec.{k}",
            "domain": "microsec",
            "value": effective[k],
            "default": spec["default"],
            "type": spec["type"],
            "description": spec["description"],
        })
    return rows, meta
