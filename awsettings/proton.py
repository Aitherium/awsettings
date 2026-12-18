"""Native ``proton`` settings domain and live diagnostics for ``awsettings``.

Manages portable Proton Pass, Proton Drive escrow, and Proton Lumo API settings
in ``~/.aither/proton.json`` with fail-closed validation and atomic writes:

* Separation of duties (SoD): ``mirror_vault`` and ``breakglass_vault`` must
  always name distinct vaults.
* PAT rotation cadence: ``pat_rotation_days`` is bounded to ``1..365`` (Proton
  Pass hard maximum is 1 year).
* Zero secret material: secret-shaped tokens (``pst_``, ``sk-``, ``ghp_``,
  ``hf_``, ``-----BEGIN``) are refused everywhere in settings values, and live
  probes never read or print secret values.
* Machine-local credential store preference (``drive_credentials_store``) stays
  home on this host rather than syncing across operating systems.

Standalone by contract: uses only Python stdlib + ``awsettings.store``.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from .store import CouldNotRunError, read_json, write_json

#: Env override for the local Proton settings JSON file.
PROTON_FILE_ENV = "AWSETTINGS_PROTON_FILE"

#: Valid enum choices for constrained Proton settings.
VALID_DRIVE_CREDENTIALS_STORES: tuple[str, ...] = ("pass", "keychain")
VALID_LUMO_MODELS: tuple[str, ...] = ("lumo-lite", "lumo-max")

#: Proton Pass personal access token (PAT) hard rotation bounds & expiry warning window.
PAT_ROTATION_MIN_DAYS = 1
PAT_ROTATION_MAX_DAYS = 365
PAT_EXPIRY_WARN_DAYS = 14

#: Callable signature matching ``(cmd, timeout=...) -> (rc, stdout, stderr)``.
Runner = Callable[..., "tuple[int, str, str]"]

#: Secret-shaped token rules refused anywhere in Proton settings values.
_SECRET_VALUE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pst_", re.compile(r"pst_", re.IGNORECASE)),
    ("sk-", re.compile(r"(?:^|[^A-Za-z0-9])sk-")),
    ("ghp_", re.compile(r"(?:^|[^A-Za-z0-9])(?:gh[pousr]_|github_pat_)")),
    ("hf_", re.compile(r"(?:^|[^A-Za-z0-9])hf_")),
    ("-----BEGIN", re.compile(r"-----BEGIN\b", re.IGNORECASE)),
)

_SEMVER_RE = re.compile(r"\b(\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?)\b")
_DRIVE_VER_RE = re.compile(r"cli-drive@(\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?)")
_PASS_VER_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?)\b")

#: Typed schema metadata and canonical defaults for ``proton.*`` settings.
PROTON_SCHEMA: dict[str, dict[str, Any]] = {
    "mirror_vault": {
        "type": "vault_name",
        "default": "AitherSecrets-Mirror",
        "description": (
            "Proton Pass vault for routine AitherSecrets mirror sync "
            "(must differ from breakglass_vault)"
        ),
    },
    "breakglass_vault": {
        "type": "vault_name",
        "default": "Aither-Breakglass",
        "description": (
            "Isolated Proton Pass break-glass vault for human-only recovery "
            "(must differ from mirror_vault)"
        ),
    },
    "escrow_dir": {
        "type": "remote_path",
        "default": "/my-files/AitherEscrow",
        "description": "Proton Drive remote directory for encrypted key escrow archives",
    },
    "drive_credentials_store": {
        "type": "enum",
        "choices": VALID_DRIVE_CREDENTIALS_STORES,
        "default": "pass",
        "description": (
            "Machine-local PROTON_DRIVE_CREDENTIALS_STORE backend "
            "(pass|keychain; stays home)"
        ),
    },
    "pat_rotation_days": {
        "type": "int",
        "min": PAT_ROTATION_MIN_DAYS,
        "max": PAT_ROTATION_MAX_DAYS,
        "default": 90,
        "description": (
            "Target Proton Pass agent PAT rotation cadence in days "
            "(1..365; Proton hard max is 1 year)"
        ),
    },
    "rke004_enabled": {
        "type": "bool",
        "default": False,
        "description": "Opt-in RKE004 root-key escrow gate against Proton Drive",
    },
    "sk004_enabled": {
        "type": "bool",
        "default": False,
        "description": "Opt-in SK004 signing-key recoverability gate against Proton Drive",
    },
    "lumo_enabled": {
        "type": "bool",
        "default": False,
        "description": (
            "Opt-in Proton Lumo API routing "
            "(API key stays in LUMO_API_KEY env / vault, never here)"
        ),
    },
    "lumo_default_model": {
        "type": "enum",
        "choices": VALID_LUMO_MODELS,
        "default": "lumo-max",
        "description": "Default Proton Lumo model (lumo-lite|lumo-max)",
    },
    "lumo_base_url": {
        "type": "url",
        "default": "https://lumo-api.proton.me/v1",
        "description": "Proton Lumo OpenAI-compatible API base URL",
    },
}

PROTON_KEYS: tuple[str, ...] = tuple(PROTON_SCHEMA.keys())


def proton_config_path(root: Path | None = None) -> Path:
    """Resolve ``~/.aither/proton.json`` (or ``$AWSETTINGS_PROTON_FILE`` / ``$AITHER_HOME``).

    ``root`` is ignored because Proton settings are per-USER, matching ``domains.PROTON``.
    """
    _ = root
    override = (os.environ.get(PROTON_FILE_ENV) or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    aither_home = (os.environ.get("AITHER_HOME") or "").strip()
    base = Path(aither_home).expanduser().resolve() if aither_home else Path.home() / ".aither"
    return base / "proton.json"


def defaults() -> dict[str, Any]:
    """Return a fresh copy of canonical default values for all ``proton.*`` keys."""
    return {k: spec["default"] for k, spec in PROTON_SCHEMA.items()}


def normalize_key(key: str) -> str:
    """Strip an optional ``proton.`` prefix and validate the key name."""
    k = (key or "").strip()
    if k.startswith("proton."):
        k = k[len("proton."):]
    if k not in PROTON_SCHEMA:
        raise ValueError(
            f"unknown proton setting {key!r}; valid keys: "
            + ", ".join(f"proton.{name}" for name in PROTON_KEYS)
        )
    return k


def detect_secret_shape(value: Any) -> str | None:
    """Return the matched secret-shape rule name if ``value`` looks like a secret, else None.

    Never returns the offending value itself so error messages cannot leak secrets.
    """
    if isinstance(value, str):
        for rule_name, rx in _SECRET_VALUE_RULES:
            if rx.search(value):
                return rule_name
        return None
    if isinstance(value, dict):
        for k, v in value.items():
            hit = detect_secret_shape(k) or detect_secret_shape(v)
            if hit:
                return hit
        return None
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            hit = detect_secret_shape(item)
            if hit:
                return hit
        return None
    return None


def assert_no_secret_shape(value: Any, *, field_name: str = "proton setting") -> None:
    """Fail closed if ``value`` contains any secret-shaped token or key material."""
    hit = detect_secret_shape(value)
    if hit:
        raise ValueError(
            f"{field_name} contains a secret-shaped value (matched {hit!r}); "
            "secrets must live in Proton Pass or env vars, never in awsettings"
        )


def validate_vault_separation(mirror_vault: str, breakglass_vault: str) -> None:
    """Enforce separation of duties between ``mirror_vault`` and ``breakglass_vault``."""
    m = (mirror_vault or "").strip()
    b = (breakglass_vault or "").strip()
    if not m:
        raise ValueError("proton.mirror_vault must be a non-empty vault name")
    if not b:
        raise ValueError("proton.breakglass_vault must be a non-empty vault name")
    if m.casefold() == b.casefold():
        raise ValueError(
            "separation of duties violation: proton.mirror_vault and "
            "proton.breakglass_vault must be distinct vaults "
            f"(both resolved to {m!r})"
        )


def parse_and_validate(key: str, raw_value: Any) -> Any:
    """Coerce and fail-closed validate a single value against ``PROTON_SCHEMA``."""
    k = normalize_key(key)
    assert_no_secret_shape(raw_value, field_name=f"proton.{k}")
    spec = PROTON_SCHEMA[k]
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
            f"proton.{k} must be a boolean (true|false), got {raw_value!r}"
        )

    if kind == "int":
        if isinstance(raw_value, (bool, float)):
            raise ValueError(
                f"proton.{k} must be an integer, got {type(raw_value).__name__}"
            )
        if isinstance(raw_value, str):
            text = raw_value.strip()
            if not re.fullmatch(r"[+-]?\d+", text):
                raise ValueError(f"proton.{k} must be an integer, got {raw_value!r}")
            val = int(text)
        elif isinstance(raw_value, int):
            val = raw_value
        else:
            raise ValueError(f"proton.{k} must be an integer, got {raw_value!r}")
        lo, hi = spec.get("min"), spec.get("max")
        if lo is not None and val < lo:
            raise ValueError(
                f"proton.{k} must be >= {lo} (Proton PAT cadence range {lo}..{hi}), got {val}"
            )
        if hi is not None and val > hi:
            raise ValueError(
                f"proton.{k} must be <= {hi} (Proton hard max is {hi} days), got {val}"
            )
        return val

    if kind == "enum":
        if not isinstance(raw_value, str):
            raise ValueError(
                f"proton.{k} must be one of {'|'.join(spec['choices'])}, got {raw_value!r}"
            )
        val = raw_value.strip().lower()
        choices = spec["choices"]
        if val not in choices:
            raise ValueError(
                f"proton.{k} must be one of {'|'.join(choices)}, got {raw_value!r}"
            )
        return val

    if kind == "vault_name":
        if not isinstance(raw_value, str):
            raise ValueError(
                f"proton.{k} must be a non-empty string, got {type(raw_value).__name__}"
            )
        val = raw_value.strip()
        if not val or any(ch in val for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"proton.{k} must be a single-line non-empty vault name")
        return val

    if kind == "remote_path":
        if not isinstance(raw_value, str):
            raise ValueError(f"proton.{k} must be a Proton Drive path string")
        val = raw_value.strip()
        if not val or not val.startswith("/"):
            raise ValueError(
                f"proton.{k} must be an absolute Proton Drive path starting with '/', "
                f"got {raw_value!r}"
            )
        if any(ch in val for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"proton.{k} must not contain control characters")
        parts = [seg for seg in val.split("/") if seg]
        if any(seg == ".." for seg in parts):
            raise ValueError(f"proton.{k} must not contain '..' path traversal segments")
        return "/" + "/".join(parts)

    if kind == "url":
        if not isinstance(raw_value, str):
            raise ValueError(f"proton.{k} must be an https:// or http:// URL string")
        val = raw_value.strip()
        if not (val.startswith("https://") or val.startswith("http://")):
            raise ValueError(
                f"proton.{k} must start with https:// or http://, got {raw_value!r}"
            )
        parsed = urlsplit(val)
        if not parsed.netloc or not parsed.hostname:
            raise ValueError(f"proton.{k} must include a valid host")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                f"proton.{k} must not embed credentials/userinfo in the URL"
            )
        return val.rstrip("/")

    val = str(raw_value).strip()
    if not val:
        raise ValueError(f"proton.{k} must be a non-empty string")
    return val


def validate_settings(settings: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a complete ``proton.*`` mapping, enforcing all invariants fail-closed."""
    assert_no_secret_shape(dict(settings), field_name="proton settings")
    validated = defaults()
    for k in PROTON_KEYS:
        if k in settings and settings[k] is not None:
            validated[k] = parse_and_validate(k, settings[k])
    validate_vault_separation(validated["mirror_vault"], validated["breakglass_vault"])
    return validated


def load_proton_settings(
    root: Path | None = None,
    *,
    path: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load effective ``proton.*`` settings (canonical defaults overlaid with local file).

    Any on-disk validation defect (SoD collision, out-of-range ``pat_rotation_days``,
    or secret-shaped value) is captured in ``meta["config_errors"]`` without leaking
    raw secret strings so ``proton_status()`` and ``proton_doctor()`` can fail closed.
    """
    target = Path(path) if path is not None else proton_config_path(root)
    eff = defaults()
    present = False
    config_errors: list[str] = []
    raw: dict[str, Any] = {}

    if target.is_file():
        try:
            loaded = read_json(target)
            present = True
            if isinstance(loaded, dict):
                raw = loaded
            else:
                config_errors.append(f"{target}: expected JSON object")
        except CouldNotRunError as exc:
            config_errors.append(str(exc))

    # Scan every key/value in the file for secret-shaped strings first.
    for raw_k, raw_v in raw.items():
        hit = detect_secret_shape(raw_v)
        if hit:
            config_errors.append(
                f"proton.{raw_k} on disk contains a secret-shaped value (matched {hit!r})"
            )

    for k in PROTON_KEYS:
        if k in raw and raw[k] is not None:
            try:
                eff[k] = parse_and_validate(k, raw[k])
            except ValueError as exc:
                msg = str(exc)
                if msg not in config_errors:
                    config_errors.append(msg)

    # Check separation of duties on effective values (and raw strings if present on disk).
    sod_ok = True
    try:
        validate_vault_separation(eff["mirror_vault"], eff["breakglass_vault"])
    except ValueError as exc:
        sod_ok = False
        config_errors.append(str(exc))

    meta: dict[str, Any] = {
        "path": str(target),
        "present": present,
        "sod_ok": sod_ok,
        "config_errors": config_errors,
    }
    return eff, meta


def ensure_proton_defaults(
    root: Path | None = None,
    *,
    path: Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Initialize or update ``~/.aither/proton.json`` atomically with validated defaults."""
    target = Path(path) if path is not None else proton_config_path(root)
    raw = read_json(target) if target.is_file() else {}
    eff, _meta = load_proton_settings(root, path=target)
    candidate = dict(eff)
    if overrides:
        for k, v in overrides.items():
            norm = normalize_key(k)
            candidate[norm] = parse_and_validate(norm, v)
    validated = validate_settings(candidate)

    # Preserve non-schema personal suite keys (apps, drive, pass_sync, etc.) cleanly.
    preserved = {k: v for k, v in raw.items() if k not in PROTON_SCHEMA}
    if preserved:
        assert_no_secret_shape(preserved, field_name="proton.json")
    persisted = {**preserved, "version": raw.get("version", 1), **validated}
    write_json(target, persisted)
    return {"path": str(target), "settings": validated}


def get_proton_setting(
    key: str,
    root: Path | None = None,
    *,
    path: Path | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Return the effective value for one ``proton.*`` key."""
    norm = normalize_key(key)
    eff, meta = load_proton_settings(root, path=path)
    return eff[norm], meta


def set_proton_setting(
    key: str,
    raw_value: Any,
    root: Path | None = None,
    *,
    path: Path | None = None,
) -> dict[str, Any]:
    """Validate and atomically persist one ``proton.*`` setting (fail-closed)."""
    norm = normalize_key(key)
    val = parse_and_validate(norm, raw_value)
    target = Path(path) if path is not None else proton_config_path(root)
    raw = read_json(target) if target.is_file() else {}
    eff, _meta = load_proton_settings(root, path=target)
    eff[norm] = val
    validated = validate_settings(eff)

    preserved = {k: v for k, v in raw.items() if k not in PROTON_SCHEMA}
    if preserved:
        assert_no_secret_shape(preserved, field_name="proton.json")
    persisted = {**preserved, "version": raw.get("version", 1), **validated}
    write_json(target, persisted)
    return {
        "key": f"proton.{norm}",
        "value": validated[norm],
        "path": str(target),
    }


def list_proton_entries(
    root: Path | None = None,
    *,
    path: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """List all ``proton.*`` keys with effective values and schema descriptions."""
    eff, meta = load_proton_settings(root, path=path)
    rows = [
        {
            "key": f"proton.{k}",
            "domain": "proton",
            "value": eff[k],
            "default": PROTON_SCHEMA[k]["default"],
            "type": PROTON_SCHEMA[k]["type"],
            "description": PROTON_SCHEMA[k]["description"],
        }
        for k in PROTON_KEYS
    ]
    return rows, meta


# ------------------------------------------------------------------ live status / doctor


def _default_runner(cmd: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    try:
        done = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return (127, "", f"{cmd[0]}: not found")
    except (OSError, subprocess.SubprocessError) as exc:
        return (126, "", f"{cmd[0]}: {exc}")
    return (done.returncode, done.stdout or "", done.stderr or "")


def _sanitize_detail(text: str, *, limit: int = 200) -> str:
    """Return a short single-line message guaranteed free of secret-shaped tokens."""
    collapsed = " ".join((text or "").split()).strip()
    if not collapsed:
        return ""
    if detect_secret_shape(collapsed):
        return "[redacted: output contained secret-shaped token]"
    if len(collapsed) > limit:
        return collapsed[:limit] + "..."
    return collapsed


def _parse_version(text: str, *, pattern: re.Pattern[str] = _SEMVER_RE) -> str | None:
    m = pattern.search(text or "")
    if m:
        return m.group(1)
    m2 = _SEMVER_RE.search(text or "")
    return m2.group(1) if m2 else None


def _parse_expire_epoch(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            try:
                iso = s[:-1] + "+00:00" if s.endswith("Z") else s
                dt = datetime.fromisoformat(iso)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                return None
    return None


def _extract_pat_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("agents", "tokens", "pats", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    return []


def proton_status(
    *,
    root: Path | None = None,
    path: Path | None = None,
    runner: Runner | None = None,
    which: Callable[[str], str | None] | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
    pat_warn_days: int = PAT_EXPIRY_WARN_DAYS,
) -> dict[str, Any]:
    """Probe live Proton Pass / Proton Drive / ``pass`` readiness without reading secrets."""
    run_cmd = runner or _default_runner
    find_bin = which or shutil.which
    env_map = os.environ if env is None else env
    now_ts = time.time() if now is None else float(now)

    settings, meta = load_proton_settings(root, path=path)
    config_errors: list[str] = list(meta.get("config_errors") or [])

    # 1. Vault separation invariant
    mirror_vault = settings["mirror_vault"]
    breakglass_vault = settings["breakglass_vault"]
    sod_ok = bool(meta.get("sod_ok", True))
    sod_detail = (
        f"{mirror_vault} != {breakglass_vault}"
        if sod_ok
        else f"SoD collision: mirror_vault and breakglass_vault both resolve to {mirror_vault!r}"
    )

    # 2. pass-cli binary + version + info + PAT list
    pass_cli_bin = find_bin("pass-cli")
    pass_cli_info: dict[str, Any] = {
        "installed": bool(pass_cli_bin),
        "path": pass_cli_bin,
        "version": None,
        "authenticated": False,
        "email": None,
        "username": None,
        "release_track": None,
        "session_has_lock": None,
        "error": "",
    }
    pats_info: dict[str, Any] = {
        "probed": False,
        "count": 0,
        "items": [],
        "nearest_expiry_days": None,
        "nearest_pat_name": None,
        "warn_threshold_days": int(pat_warn_days),
        "expiring_soon": False,
        "expired": False,
        "error": "",
    }

    if pass_cli_bin:
        rc_v, out_v, err_v = run_cmd(["pass-cli", "--version"], timeout=10.0)
        if rc_v == 0:
            pass_cli_info["version"] = _parse_version(out_v or err_v)
        else:
            pass_cli_info["error"] = _sanitize_detail(err_v or out_v) or f"exit {rc_v}"

        rc_i, out_i, err_i = run_cmd(["pass-cli", "info", "--output", "json"], timeout=15.0)
        if rc_i == 0:
            try:
                parsed_info = json.loads(out_i) if out_i.strip() else {}
            except ValueError:
                parsed_info = {}
            if isinstance(parsed_info, dict) and (
                parsed_info.get("email") or parsed_info.get("username")
            ):
                pass_cli_info["authenticated"] = True
                pass_cli_info["email"] = (
                    str(parsed_info["email"]).strip() if parsed_info.get("email") else None
                )
                pass_cli_info["username"] = (
                    str(parsed_info["username"]).strip() if parsed_info.get("username") else None
                )
                pass_cli_info["release_track"] = (
                    str(parsed_info["release_track"]).strip()
                    if parsed_info.get("release_track")
                    else None
                )
                if isinstance(parsed_info.get("session_has_lock"), bool):
                    pass_cli_info["session_has_lock"] = parsed_info["session_has_lock"]
            else:
                pass_cli_info["error"] = "pass-cli info returned no authenticated account"
        else:
            pass_cli_info["error"] = (
                _sanitize_detail(err_i or out_i) or f"pass-cli info exited {rc_i}"
            )

        if pass_cli_info["authenticated"]:
            pats_info["probed"] = True
            rc_a, out_a, err_a = run_cmd(
                ["pass-cli", "agent", "list", "--output", "json"], timeout=15.0
            )
            if rc_a == 0:
                try:
                    raw_pats = json.loads(out_a) if out_a.strip() else []
                except ValueError as exc:
                    pats_info["error"] = f"invalid JSON from pass-cli agent list: {exc}"
                    raw_pats = []
                records = _extract_pat_records(raw_pats)
                safe_items: list[dict[str, Any]] = []
                nearest_days: float | None = None
                nearest_name: str | None = None
                for rec in records:
                    name = _sanitize_detail(str(rec.get("name") or "<unnamed>"), limit=80)
                    exp_ts = _parse_expire_epoch(
                        rec.get("expire_time")
                        if "expire_time" in rec
                        else rec.get("expires_at")
                    )
                    days_rem: float | None = None
                    expires_at_iso: str | None = None
                    expired = False
                    expiring_soon = False
                    if exp_ts is not None:
                        days_rem = round((exp_ts - now_ts) / 86400.0, 1)
                        expires_at_iso = datetime.fromtimestamp(
                            exp_ts, tz=timezone.utc
                        ).strftime("%Y-%m-%dT%H:%M:%SZ")
                        expired = days_rem <= 0.0
                        expiring_soon = (not expired) and (days_rem <= float(pat_warn_days))
                        if nearest_days is None or days_rem < nearest_days:
                            nearest_days = days_rem
                            nearest_name = name
                    # Deliberately omit pat_id / any token field from output.
                    safe_items.append({
                        "name": name,
                        "expire_time": int(exp_ts) if exp_ts is not None else None,
                        "expires_at": expires_at_iso,
                        "days_remaining": days_rem,
                        "expired": expired,
                        "expiring_soon": expiring_soon,
                    })
                pats_info["count"] = len(safe_items)
                pats_info["items"] = safe_items
                pats_info["nearest_expiry_days"] = nearest_days
                pats_info["nearest_pat_name"] = nearest_name
                pats_info["expired"] = any(item["expired"] for item in safe_items)
                pats_info["expiring_soon"] = any(item["expiring_soon"] for item in safe_items)
            else:
                pats_info["error"] = (
                    _sanitize_detail(err_a or out_a) or f"pass-cli agent list exited {rc_a}"
                )

    # 3. proton-drive version
    drive_bin = find_bin("proton-drive")
    proton_drive_info: dict[str, Any] = {
        "installed": bool(drive_bin),
        "path": drive_bin,
        "version": None,
        "error": "",
    }
    if drive_bin:
        rc_d, out_d, err_d = run_cmd(["proton-drive", "version"], timeout=10.0)
        if rc_d == 0:
            proton_drive_info["version"] = _parse_version(
                out_d or err_d, pattern=_DRIVE_VER_RE
            )
        else:
            proton_drive_info["error"] = _sanitize_detail(err_d or out_d) or f"exit {rc_d}"

    # 4. pass binary & PROTON_DRIVE_CREDENTIALS_STORE
    pass_bin = find_bin("pass")
    pass_version: str | None = None
    if pass_bin:
        rc_p, out_p, err_p = run_cmd(["pass", "--version"], timeout=10.0)
        if rc_p == 0:
            pass_version = _parse_version(out_p or err_p, pattern=_PASS_VER_RE)

    configured_store = settings["drive_credentials_store"]
    env_store = (env_map.get("PROTON_DRIVE_CREDENTIALS_STORE") or "").strip()
    env_store_valid = (not env_store) or (env_store in VALID_DRIVE_CREDENTIALS_STORES)
    store_ready = (
        env_store_valid
        and (configured_store != "pass" or bool(pass_bin))
    )
    credentials_store_info: dict[str, Any] = {
        "configured": configured_store,
        "env_var": "PROTON_DRIVE_CREDENTIALS_STORE",
        "env_value": env_store,
        "env_valid": env_store_valid,
        "env_matches": bool(env_store) and env_store == configured_store,
        "pass_installed": bool(pass_bin),
        "pass_path": pass_bin,
        "pass_version": pass_version,
        "ready": store_ready,
    }

    return {
        "config": {
            "path": meta["path"],
            "present": meta["present"],
            "errors": config_errors,
        },
        "settings": settings,
        "vault_separation": {
            "ok": sod_ok,
            "mirror_vault": mirror_vault,
            "breakglass_vault": breakglass_vault,
            "detail": sod_detail,
        },
        "pass_cli": pass_cli_info,
        "pats": pats_info,
        "proton_drive": proton_drive_info,
        "credentials_store": credentials_store_info,
    }


def proton_doctor(
    *,
    root: Path | None = None,
    path: Path | None = None,
    runner: Runner | None = None,
    which: Callable[[str], str | None] | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
    pat_warn_days: int = PAT_EXPIRY_WARN_DAYS,
) -> dict[str, Any]:
    """Run actionable Proton Pass / Drive / SoD / PAT health checks (zero secrets)."""
    st = proton_status(
        root=root,
        path=path,
        runner=runner,
        which=which,
        env=env,
        now=now,
        pat_warn_days=pat_warn_days,
    )
    checks: list[dict[str, Any]] = []

    def _add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. Config integrity
    cfg_errors = st["config"]["errors"]
    if cfg_errors:
        _add("config", "fail", "; ".join(cfg_errors))
    else:
        state = "present" if st["config"]["present"] else "defaults"
        _add("config", "ok", f"{st['config']['path']} ({state})")

    # 2. Vault separation of duties
    sod = st["vault_separation"]
    if sod["ok"]:
        _add("vault_separation", "ok", sod["detail"])
    else:
        _add("vault_separation", "fail", sod["detail"])

    # 3. pass-cli binary
    pc = st["pass_cli"]
    if not pc["installed"]:
        _add("pass_cli", "fail", "pass-cli not found on PATH")
    else:
        ver = pc["version"] or "unknown"
        _add("pass_cli", "ok", f"pass-cli {ver} ({pc['path']})")

    # 4. pass-cli authentication
    if not pc["installed"]:
        _add("pass_cli_auth", "fail", "skipped: pass-cli is not installed")
    elif pc["authenticated"]:
        acct = pc["email"] or pc["username"] or "authenticated"
        extra = f" ({pc['username']})" if pc["email"] and pc["username"] else ""
        _add("pass_cli_auth", "ok", f"authenticated as {acct}{extra}")
    else:
        err = pc["error"] or "not authenticated"
        _add("pass_cli_auth", "fail", f"pass-cli unauthenticated: {err}")

    # 5. Agent PAT expiry
    pats = st["pats"]
    if not pc["installed"] or not pc["authenticated"]:
        _add("pat_expiry", "warn", "skipped: pass-cli session not authenticated")
    elif pats["error"]:
        _add("pat_expiry", "warn", f"could not list PATs: {pats['error']}")
    elif pats["count"] == 0:
        _add("pat_expiry", "warn", "no Proton Pass agent PATs found")
    elif pats["expired"]:
        _add(
            "pat_expiry",
            "fail",
            f"PAT {pats['nearest_pat_name']!r} is EXPIRED ({pats['nearest_expiry_days']}d)",
        )
    elif pats["expiring_soon"]:
        _add(
            "pat_expiry",
            "warn",
            f"PAT {pats['nearest_pat_name']!r} expires in {pats['nearest_expiry_days']}d "
            f"(<= {pats['warn_threshold_days']}d threshold); rotate with `pass-cli agent renew`",
        )
    else:
        _add(
            "pat_expiry",
            "ok",
            f"{pats['count']} PAT(s); nearest {pats['nearest_pat_name']!r} expires in "
            f"{pats['nearest_expiry_days']}d",
        )

    # 6. proton-drive binary
    pd = st["proton_drive"]
    if not pd["installed"]:
        _add("proton_drive", "fail", "proton-drive not found on PATH")
    else:
        ver = pd["version"] or "unknown"
        _add("proton_drive", "ok", f"proton-drive {ver} ({pd['path']})")

    # 7. pass binary & PROTON_DRIVE_CREDENTIALS_STORE
    cs = st["credentials_store"]
    pass_label = (
        f"pass {cs['pass_version'] or 'installed'}" if cs["pass_installed"] else "pass missing"
    )
    if not cs["env_valid"]:
        _add(
            "credentials_store",
            "fail",
            f"PROTON_DRIVE_CREDENTIALS_STORE={cs['env_value']!r} is invalid "
            f"(valid: {'|'.join(VALID_DRIVE_CREDENTIALS_STORES)})",
        )
    elif cs["configured"] == "pass" and not cs["pass_installed"]:
        _add(
            "credentials_store",
            "fail",
            "drive_credentials_store='pass' but `pass` binary was not found on PATH",
        )
    elif cs["configured"] == "pass" and not cs["env_value"]:
        _add(
            "credentials_store",
            "warn",
            f"{pass_label}; PROTON_DRIVE_CREDENTIALS_STORE is unset in current shell "
            "(configured: 'pass'; export PROTON_DRIVE_CREDENTIALS_STORE=pass)",
        )
    elif cs["env_value"] and cs["env_value"] != cs["configured"]:
        _add(
            "credentials_store",
            "warn",
            f"{pass_label}; PROTON_DRIVE_CREDENTIALS_STORE={cs['env_value']!r} "
            f"differs from configured {cs['configured']!r}",
        )
    else:
        env_note = cs["env_value"] or cs["configured"]
        _add(
            "credentials_store",
            "ok",
            f"{pass_label}; PROTON_DRIVE_CREDENTIALS_STORE={env_note}",
        )

    errors = [c["detail"] for c in checks if c["status"] == "fail"]
    warnings = [c["detail"] for c in checks if c["status"] == "warn"]
    overall = "fail" if errors else ("warn" if warnings else "ok")
    ok = len(errors) == 0
    return {
        "ok": ok,
        "status": overall,
        "exit_code": 0 if ok else 1,
        "checks": checks,
        "warnings": warnings,
        "errors": errors,
        "details": st,
    }


# ------------------------------------------------------------------ CLI


def _print_status_human(st: dict[str, Any]) -> None:
    cfg = st["config"]
    settings = st["settings"]
    sod = st["vault_separation"]
    pc = st["pass_cli"]
    pats = st["pats"]
    pd = st["proton_drive"]
    cs = st["credentials_store"]

    print("awsettings proton status")
    print(f"  config       {cfg['path']} ({'present' if cfg['present'] else 'defaults'})")
    if cfg["errors"]:
        for err in cfg["errors"]:
            print(f"  config ERR   {err}")
    sod_tag = "ok" if sod["ok"] else "FAIL"
    print(f"  vaults SoD   [{sod_tag}] {sod['detail']}")
    print(f"  escrow_dir   {settings['escrow_dir']}")
    print(
        f"  gates        rke004={settings['rke004_enabled']}  "
        f"sk004={settings['sk004_enabled']}  "
        f"pat_rotation_days={settings['pat_rotation_days']}"
    )
    print(
        f"  lumo         enabled={settings['lumo_enabled']}  "
        f"model={settings['lumo_default_model']}  "
        f"base_url={settings['lumo_base_url']}"
    )
    if pc["installed"]:
        acct = pc["email"] or pc["username"] or "unauthenticated"
        if pc["authenticated"]:
            auth_state = f"authenticated ({acct})"
        else:
            auth_state = f"unauthenticated ({pc['error'] or 'sign in'})"
        print(f"  pass-cli     {pc['version'] or 'unknown'}  {auth_state}")
    else:
        print("  pass-cli     NOT INSTALLED")
    if pats["probed"]:
        if pats["error"]:
            print(f"  agent PATs   error: {pats['error']}")
        elif pats["count"] == 0:
            print("  agent PATs   none")
        else:
            if pats["expired"]:
                flag = "EXPIRED"
            elif pats["expiring_soon"]:
                flag = "WARN<=14d"
            else:
                flag = "ok"
            print(
                f"  agent PATs   [{flag}] {pats['count']} token(s); "
                f"nearest={pats['nearest_pat_name']} ({pats['nearest_expiry_days']}d)"
            )
    if pd["installed"]:
        print(f"  proton-drive {pd['version'] or 'unknown'}  ({pd['path']})")
    else:
        print("  proton-drive NOT INSTALLED")
    pass_txt = (
        f"pass {cs['pass_version'] or 'installed'}"
        if cs["pass_installed"]
        else "pass NOT INSTALLED"
    )
    env_txt = cs["env_value"] or "<unset>"
    print(
        f"  cred store   {pass_txt}  configured={cs['configured']}  "
        f"PROTON_DRIVE_CREDENTIALS_STORE={env_txt}"
    )


def _print_doctor_human(rep: dict[str, Any]) -> None:
    print("awsettings proton doctor")
    for chk in rep["checks"]:
        tag = chk["status"].upper().ljust(4)
        print(f"  [{tag}] {chk['name']:<18} {chk['detail']}")
    print(
        f"\nverdict: {rep['status']} "
        f"({len(rep['errors'])} error(s), {len(rep['warnings'])} warning(s))"
    )


def add_arguments(p) -> None:
    """Register subcommands under ``awsettings proton``."""
    sub = p.add_subparsers(dest="proton_cmd")

    p_st = sub.add_parser(
        "status",
        help="show Proton settings, live CLI versions, auth, PAT expiry, and SoD state",
    )
    p_st.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    p_doc = sub.add_parser("doctor", help="run live Proton Pass / Drive / PAT / SoD health checks")
    p_doc.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    p_ls = sub.add_parser("list", help="list all proton.* settings and effective values")
    p_ls.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    p_get = sub.add_parser("get", help="read one proton.* setting (or all when omitted)")
    p_get.add_argument("key", nargs="?", default="", help="setting key (e.g. mirror_vault)")

    p_set = sub.add_parser("set", help="validate and atomically persist one proton.* setting")
    p_set.add_argument("key", help="setting key (e.g. pat_rotation_days)")
    p_set.add_argument("value", help="value (JSON or plain string)")

    sub.add_parser("init", help="write validated defaults to ~/.aither/proton.json")


def cmd_proton(args) -> int:
    """Dispatch ``awsettings proton <status|doctor|list|get|set|init>``."""
    action = getattr(args, "proton_cmd", None) or "status"

    if action == "status":
        st = proton_status()
        if getattr(args, "json", False):
            print(json.dumps(st, indent=2, ensure_ascii=False))
        else:
            _print_status_human(st)
        return 0

    if action == "doctor":
        rep = proton_doctor()
        if getattr(args, "json", False):
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            _print_doctor_human(rep)
        return int(rep["exit_code"])

    if action == "list":
        rows, meta = list_proton_entries()
        if getattr(args, "json", False):
            print(json.dumps({"entries": rows, "proton": meta}, indent=2, ensure_ascii=False))
            return 0
        for row in rows:
            print(f"{row['key']} = {json.dumps(row['value'], ensure_ascii=False)}")
        return 0

    if action == "get":
        key = (getattr(args, "key", "") or "").strip()
        if not key or key == "proton":
            eff, _meta = load_proton_settings()
            print(json.dumps(eff, indent=2, ensure_ascii=False))
            return 0
        try:
            val, _meta = get_proton_setting(key)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        print(json.dumps(val, indent=2, ensure_ascii=False))
        return 0

    if action == "set":
        raw_val = getattr(args, "value", "")
        try:
            parsed_val = json.loads(raw_val)
        except (json.JSONDecodeError, TypeError):
            parsed_val = raw_val
        try:
            res = set_proton_setting(getattr(args, "key", ""), parsed_val)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not getattr(args, "quiet", False):
            print(f"set {res['key']} = {json.dumps(res['value'])} in {res['path']}")
        return 0

    if action == "init":
        try:
            res = ensure_proton_defaults()
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not getattr(args, "quiet", False):
            print(f"initialized {res['path']}")
        return 0

    return 1


# ------------------------------------------------------------------ self-test


def self_test() -> list[str]:
    """Pure offline checks for Proton schema, SoD, PAT bounds, and secret-shape refusal."""
    problems: list[str] = []

    d = defaults()
    if d["mirror_vault"] != "AitherSecrets-Mirror" or d["breakglass_vault"] != "Aither-Breakglass":
        problems.append("default mirror_vault/breakglass_vault mismatch")
    if d["pat_rotation_days"] != 90:
        problems.append("default pat_rotation_days is not 90")
    if d["rke004_enabled"] or d["sk004_enabled"] or d["lumo_enabled"]:
        problems.append("opt-in flags must default to False")

    sod_rejected = False
    try:
        validate_vault_separation("Aither-Breakglass", "aither-breakglass")
    except ValueError:
        sod_rejected = True
    if not sod_rejected:
        problems.append("SoD validator accepted colliding mirror/breakglass vaults")

    for bad_days in (0, -5, 366, 1000, True):
        rejected = False
        try:
            parse_and_validate("pat_rotation_days", bad_days)
        except ValueError:
            rejected = True
        if not rejected:
            problems.append(f"pat_rotation_days accepted out-of-range value {bad_days!r}")

    for sample in (
        "pst_fake_token_1234",
        "sk-fake-secret-1234",
        "ghp_1234567890abcdef",
        "hf_1234567890abcdef",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ):
        try:
            parse_and_validate("mirror_vault", sample)
            problems.append(f"secret-shaped value was accepted ({detect_secret_shape(sample)})")
        except ValueError as exc:
            if sample in str(exc):
                problems.append("secret-shape error message echoed raw secret value")

    return problems
