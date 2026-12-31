"""``awsettings antigravity`` -- declarative runtime & model-provider toggle for Google Antigravity.

    awsettings antigravity show [--json]              current intent + live host state
    awsettings antigravity check [--json]             0 ok · 1 drift · 2 error
    awsettings antigravity set [flags] [--no-apply]   update intent and apply it
    awsettings antigravity apply [--dry-run]          reconcile live host state to intent

Two independent toggles, persisted in ``~/.aither/awsettings/antigravity-mode.json``:

  * **runtime**: ``awnix`` (WSL distro, pins ``ANTIGRAVITY_WSL_DISTRO`` + ``wsl_state.json`` +
    ``JETSKI_LS_PORT`` so ``wsl_loopback_proxy.py`` can bridge the language server even when
    ``wslrelay.exe`` wedges) vs ``windows`` (local Windows LS; clears ``ANTIGRAVITY_WSL_DISTRO``
    and ``JETSKI_LS_PORT`` so Windows mode uses a dynamic port and never collides with the proxy).
  * **provider**: ``gemini`` (standard Google account / credits; clears ``AGY_LLM_GATEWAY_*``),
    ``fusion`` (Copilot-Fusion-style hybrid local+cloud router via ``aither-local-bridge`` on
    ``:8287`` — zero-credit local ``aitherzeal-35b``/``bonsai2.5-27b`` first with automatic
    mid-request failover across local + cloud), or ``local`` (strictly local GPU lanes only).

Stdlib-only. On Windows, user environment variables are read/written via ``winreg``
(``HKCU\\Environment``) with a ``WM_SETTINGCHANGE`` broadcast so Explorer/taskbar launches
pick up changes immediately without spawning PowerShell. On WSL2 (``awnix``), transparently
bridges to Windows ``HKCU\\Environment`` via ``reg.exe`` and syncs the Windows user profile's
``antigravity-mode.json`` + ``wsl_state.json`` so hooks inside WSL update Windows Antigravity too.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .store import read_json, write_json

RUNTIMES = ("awnix", "windows")
PROVIDERS = ("gemini", "fusion", "local")
WIRE_PROTOCOLS = ("openai", "genai")

DEFAULT_DISTRO = "awnix"
DEFAULT_LS_PORT = 47981
DEFAULT_GATEWAY_URL = "http://127.0.0.1:8287"
DEFAULT_WIRE_PROTOCOL = "openai"
DEFAULT_GATEWAY_API_KEY = "local-aither"
DEFAULT_FUSION_MODELS = "aither-fusion,aither-fusion-max,aitherzeal-35b,bonsai2.5-27b,deepseek-flash,bonsai-4b"

ENV_WSL_DISTRO = "ANTIGRAVITY_WSL_DISTRO"
ENV_LS_PORT = "JETSKI_LS_PORT"
ENV_GW_URL = "AGY_LLM_GATEWAY_URL"
ENV_GW_API_KEY = "AGY_LLM_GATEWAY_API_KEY"
ENV_GW_PROTOCOL = "AGY_LLM_GATEWAY_WIRE_PROTOCOL"
ENV_GW_MODELS = "AGY_LLM_GATEWAY_MODELS"

_ALL_MANAGED_ENV = (
    ENV_WSL_DISTRO,
    ENV_LS_PORT,
    ENV_GW_URL,
    ENV_GW_API_KEY,
    ENV_GW_PROTOCOL,
    ENV_GW_MODELS,
)


def _wsl_windows_reg_exe() -> Optional[str]:
    """Return Windows reg.exe path when running inside WSL2 (not native Linux/Windows)."""
    if sys.platform == "win32":
        return None
    if os.environ.get("AWSETTINGS_NO_WSL_WINREG", "").strip() == "1":
        return None
    for cand in ("/var/mnt/c/Windows/System32/reg.exe", "/mnt/c/Windows/System32/reg.exe"):
        if os.path.isfile(cand):
            return cand
    return None


def _wsl_windows_user_home() -> Optional[Path]:
    """Locate the active Windows user profile directory when running inside WSL2."""
    if sys.platform == "win32":
        return None
    for root in (Path("/var/mnt/c/Users"), Path("/mnt/c/Users")):
        if not root.is_dir():
            continue
        best: Optional[Path] = None
        best_score = -1
        try:
            for child in root.iterdir():
                if not child.is_dir() or child.name.lower() in ("public", "default", "default user", "all users"):
                    continue
                score = 0
                if (child / ".aither" / "awsettings" / "antigravity-mode.json").is_file():
                    score += 4
                if (child / "AppData" / "Roaming" / "Antigravity").is_dir():
                    score += 2
                if (child / ".aither").is_dir():
                    score += 1
                if score > best_score:
                    best_score = score
                    best = child
        except OSError:
            continue
        if best is not None and best_score > 0:
            return best
    return None


def mode_intent_path() -> Path:
    override = (os.environ.get("AWSETTINGS_ANTIGRAVITY_MODE_FILE") or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    aither_home = (os.environ.get("AITHER_HOME") or "").strip()
    if aither_home:
        return Path(aither_home).expanduser() / "awsettings" / "antigravity-mode.json"
    win_home = _wsl_windows_user_home()
    if win_home is not None:
        return win_home / ".aither" / "awsettings" / "antigravity-mode.json"
    return Path.home() / ".aither" / "awsettings" / "antigravity-mode.json"


def wsl_state_path() -> Path:
    override = (os.environ.get("AWSETTINGS_ANTIGRAVITY_WSL_STATE") or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    appdata = (os.environ.get("APPDATA") or "").strip()
    if appdata:
        return Path(appdata) / "Antigravity" / "wsl_state.json"
    win_home = _wsl_windows_user_home()
    if win_home is not None:
        return win_home / "AppData" / "Roaming" / "Antigravity" / "wsl_state.json"
    return Path.home() / "AppData" / "Roaming" / "Antigravity" / "wsl_state.json"


@dataclass
class AntigravityMode:
    runtime: str = "awnix"
    distro: str = DEFAULT_DISTRO
    ls_port: int = DEFAULT_LS_PORT
    provider: str = "gemini"
    gateway_url: str = DEFAULT_GATEWAY_URL
    gateway_api_key: str = DEFAULT_GATEWAY_API_KEY
    wire_protocol: str = DEFAULT_WIRE_PROTOCOL
    models: str = ""
    failover: bool = True
    failover_cooldown_minutes: int = 60
    failover_active: bool = False
    failover_until: str = ""

    def validate(self) -> None:
        if self.runtime not in RUNTIMES:
            raise ValueError(f"runtime must be one of {RUNTIMES}, got {self.runtime!r}")
        if self.provider not in PROVIDERS:
            raise ValueError(f"provider must be one of {PROVIDERS}, got {self.provider!r}")
        if self.wire_protocol not in WIRE_PROTOCOLS:
            raise ValueError(
                f"wire_protocol must be one of {WIRE_PROTOCOLS}, got {self.wire_protocol!r}"
            )
        if not (1024 <= int(self.ls_port) <= 65535):
            raise ValueError(f"ls_port must be 1024..65535, got {self.ls_port!r}")
        if int(self.failover_cooldown_minutes) < 1:
            raise ValueError(
                f"failover_cooldown_minutes must be >= 1, got {self.failover_cooldown_minutes!r}"
            )
        if self.runtime == "awnix" and not (self.distro or "").strip():
            raise ValueError("distro is required when runtime='awnix'")
        if self.provider in ("local", "fusion") and not (self.gateway_url or "").strip():
            raise ValueError(f"gateway_url is required when provider={self.provider!r}")


def load_intent(path: Optional[Path] = None) -> tuple[AntigravityMode, str]:
    """Return ``(intent, source)`` where source is the path or ``'default'``."""
    target = Path(path) if path is not None else mode_intent_path()
    raw = read_json(target)
    if not raw:
        return AntigravityMode(), "default"
    gw_url = str(raw.get("gateway_url", DEFAULT_GATEWAY_URL)).strip() or DEFAULT_GATEWAY_URL
    # Auto-heal retired :8286 default to live :8287 aither-local-bridge
    if gw_url.rstrip("/") == "http://127.0.0.1:8286":
        gw_url = DEFAULT_GATEWAY_URL
    mode = AntigravityMode(
        runtime=str(raw.get("runtime", "awnix")),
        distro=str(raw.get("distro", DEFAULT_DISTRO)),
        ls_port=int(raw.get("ls_port", DEFAULT_LS_PORT)),
        provider=str(raw.get("provider", "gemini")),
        gateway_url=gw_url,
        gateway_api_key=str(raw.get("gateway_api_key", DEFAULT_GATEWAY_API_KEY)),
        wire_protocol=str(raw.get("wire_protocol", DEFAULT_WIRE_PROTOCOL)),
        models=str(raw.get("models", "")),
        failover=bool(raw.get("failover", True)),
        failover_cooldown_minutes=int(raw.get("failover_cooldown_minutes", 60)),
        failover_active=bool(raw.get("failover_active", False)),
        failover_until=str(raw.get("failover_until", "")),
    )
    mode.validate()
    return mode, str(target)


def save_intent(mode: AntigravityMode, path: Optional[Path] = None) -> Path:
    mode.validate()
    target = Path(path) if path is not None else mode_intent_path()
    write_json(target, asdict(mode))
    return target


# --- OS user-environment adapter (Windows HKCU\Environment; POSIX process env) ----


def _broadcast_win_env_change() -> None:
    if sys.platform != "win32":
        return
    try:
        hwnd_broadcast = 0xFFFF
        wm_settingchange = 0x001A
        smto_abortifhung = 0x0002
        ctypes.windll.user32.SendMessageTimeoutW(
            hwnd_broadcast,
            wm_settingchange,
            0,
            "Environment",
            smto_abortifhung,
            2000,
            None,
        )
    except Exception:  # noqa: BLE001 — best-effort Explorer refresh
        pass


def default_env_get(name: str) -> str:
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, name)
                return str(val or "")
        except FileNotFoundError:
            return ""
        except OSError:
            return os.environ.get(name, "")
    reg = _wsl_windows_reg_exe()
    if reg:
        try:
            p = subprocess.run(
                [reg, "query", r"HKCU\Environment", "/v", name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if p.returncode == 0:
                for ln in p.stdout.splitlines():
                    parts = ln.strip().split(None, 2)
                    if len(parts) >= 3 and parts[0].lower() == name.lower():
                        return parts[2].strip()
                return ""
            return ""
        except (OSError, subprocess.SubprocessError):
            pass
    return os.environ.get(name, "")


def default_env_set(name: str, value: Optional[str]) -> None:
    if value is None or value == "":
        os.environ.pop(name, None)
    else:
        os.environ[name] = value

    if sys.platform == "win32":
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE
        ) as key:
            if value is None or value == "":
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))
        return

    reg = _wsl_windows_reg_exe()
    if reg:
        if value is None or value == "":
            subprocess.run(
                [reg, "delete", r"HKCU\Environment", "/v", name, "/f"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
                check=False,
            )
        else:
            subprocess.run(
                [reg, "add", r"HKCU\Environment", "/v", name, "/t", "REG_SZ", "/d", str(value), "/f"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
                check=False,
            )


def _sync_bridge_mode(mode: AntigravityMode) -> None:
    """Best-effort sync of the live local bridge (:8287) routing mode."""
    if mode.provider not in ("fusion", "local") or not (mode.gateway_url or "").strip():
        return
    bridge_mode = "fusion" if mode.provider == "fusion" else "local"
    url = mode.gateway_url.rstrip("/")
    if url.endswith("/v1"):
        url = url[:-3]
    try:
        body = json.dumps({"mode": bridge_mode}).encode("utf-8")
        req = urllib.request.Request(
            f"{url}/fusion/mode",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=1.5):
            pass
    except (OSError, urllib.error.URLError, ValueError):
        pass


def desired_env(mode: AntigravityMode) -> dict[str, Optional[str]]:
    """Exact target values (None = unset) for every managed env var."""
    mode.validate()
    env: dict[str, Optional[str]] = {k: None for k in _ALL_MANAGED_ENV}
    if mode.runtime == "awnix":
        env[ENV_WSL_DISTRO] = mode.distro
        env[ENV_LS_PORT] = str(int(mode.ls_port))
    if mode.provider in ("local", "fusion"):
        env[ENV_GW_URL] = mode.gateway_url
        env[ENV_GW_API_KEY] = (mode.gateway_api_key or DEFAULT_GATEWAY_API_KEY).strip() or DEFAULT_GATEWAY_API_KEY
        env[ENV_GW_PROTOCOL] = mode.wire_protocol
        models = mode.models.strip()
        if not models and mode.provider == "fusion":
            models = DEFAULT_FUSION_MODELS
        env[ENV_GW_MODELS] = models or None
    return env


def desired_wsl_distro(mode: AntigravityMode) -> str:
    return mode.distro if mode.runtime == "awnix" else ""


def read_live_state(
    *,
    env_get: Callable[[str], str] = default_env_get,
    state_file: Optional[Path] = None,
) -> dict[str, Any]:
    sfile = Path(state_file) if state_file is not None else wsl_state_path()
    wsl_distro_file = ""
    if sfile.is_file():
        try:
            doc = json.loads(sfile.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                wsl_distro_file = str(doc.get("distro") or "")
        except (OSError, ValueError):
            wsl_distro_file = ""

    env_vals = {k: env_get(k) for k in _ALL_MANAGED_ENV}
    effective_distro = env_vals[ENV_WSL_DISTRO] or wsl_distro_file
    effective_runtime = "awnix" if effective_distro else "windows"
    if env_vals[ENV_GW_URL]:
        effective_provider = "fusion" if "aither-fusion" in (env_vals[ENV_GW_MODELS] or "") else "local"
    else:
        effective_provider = "gemini"
    return {
        "effective_runtime": effective_runtime,
        "effective_distro": effective_distro,
        "effective_provider": effective_provider,
        "wsl_state_file": str(sfile),
        "wsl_state_distro": wsl_distro_file,
        "env": env_vals,
    }


def check_drift(
    mode: AntigravityMode,
    *,
    env_get: Callable[[str], str] = default_env_get,
    state_file: Optional[Path] = None,
) -> dict[str, Any]:
    live = read_live_state(env_get=env_get, state_file=state_file)
    want_env = desired_env(mode)
    want_distro = desired_wsl_distro(mode)
    drift: list[dict[str, Any]] = []

    for key, expected in want_env.items():
        actual = live["env"].get(key, "") or ""
        exp_str = expected or ""
        if actual != exp_str:
            drift.append({"kind": "env", "key": key, "actual": actual, "expected": exp_str})

    if sys.platform == "win32" or _wsl_windows_reg_exe() is not None or (state_file is not None):
        if live["wsl_state_distro"] != want_distro:
            drift.append(
                {
                    "kind": "wsl_state",
                    "path": live["wsl_state_file"],
                    "actual": live["wsl_state_distro"],
                    "expected": want_distro,
                }
            )

    return {"ok": not drift, "drift": drift, "live": live, "intent": asdict(mode)}


def apply_intent(
    mode: AntigravityMode,
    *,
    dry_run: bool = False,
    env_get: Callable[[str], str] = default_env_get,
    env_set: Callable[[str, Optional[str]], None] = default_env_set,
    state_file: Optional[Path] = None,
    broadcast: bool = True,
) -> dict[str, Any]:
    mode.validate()
    before = check_drift(mode, env_get=env_get, state_file=state_file)
    changes = list(before["drift"])
    if dry_run or not changes:
        return {
            "ok": True,
            "dry_run": dry_run,
            "changed": bool(changes),
            "changes": changes,
            "relaunch_required": bool(changes) and not dry_run,
            "intent": asdict(mode),
            "live": before["live"],
        }

    want_env = desired_env(mode)
    env_touched = False
    for key, val in want_env.items():
        cur = env_get(key) or ""
        if cur != (val or ""):
            env_set(key, val)
            env_touched = True

    if env_touched and broadcast:
        _broadcast_win_env_change()

    sfile = Path(state_file) if state_file is not None else wsl_state_path()
    if sys.platform == "win32" or _wsl_windows_reg_exe() is not None or state_file is not None:
        want_distro = desired_wsl_distro(mode)
        sfile.parent.mkdir(parents=True, exist_ok=True)
        sfile.write_text(
            json.dumps({"distro": want_distro}, separators=(",", ":")),
            encoding="utf-8",
        )

    if broadcast:
        _sync_bridge_mode(mode)

    after = check_drift(mode, env_get=env_get, state_file=state_file)
    return {
        "ok": after["ok"],
        "dry_run": False,
        "changed": True,
        "changes": changes,
        "relaunch_required": True,
        "intent": asdict(mode),
        "live": after["live"],
        "remaining_drift": after["drift"],
    }


def trigger_failover(
    reason: str = "QUOTA_EXHAUSTED",
    *,
    target_provider: str = "fusion",
    intent_path: Optional[Path] = None,
    env_get: Callable[[str], str] = default_env_get,
    env_set: Callable[[str, Optional[str]], None] = default_env_set,
    state_file: Optional[Path] = None,
    now: Optional[datetime] = None,
    broadcast: bool = True,
) -> dict[str, Any]:
    """Flip Antigravity provider ``gemini -> fusion|local`` on quota exhaustion, with auto-restore."""
    mode, _ = load_intent(intent_path)
    if not mode.failover:
        return {"ok": True, "triggered": False, "reason": "failover disabled", "intent": asdict(mode)}
    if mode.provider in ("local", "fusion"):
        return {"ok": True, "triggered": False, "reason": f"already on {mode.provider}", "intent": asdict(mode)}

    ts = now or datetime.now(timezone.utc)
    until = (ts + timedelta(minutes=int(mode.failover_cooldown_minutes))).isoformat()
    mode.provider = target_provider if target_provider in ("fusion", "local") else "fusion"
    mode.failover_active = True
    mode.failover_until = until
    save_intent(mode, intent_path)
    res = apply_intent(
        mode,
        env_get=env_get,
        env_set=env_set,
        state_file=state_file,
        broadcast=broadcast,
    )
    res["triggered"] = True
    res["reason"] = reason
    res["failover_until"] = until
    return res


def maybe_restore_primary(
    *,
    force: bool = False,
    intent_path: Optional[Path] = None,
    env_get: Callable[[str], str] = default_env_get,
    env_set: Callable[[str, Optional[str]], None] = default_env_set,
    state_file: Optional[Path] = None,
    now: Optional[datetime] = None,
    broadcast: bool = True,
) -> dict[str, Any]:
    """Restore ``provider=gemini`` once the failover cooldown expires (or when ``force=True``)."""
    mode, _ = load_intent(intent_path)
    if not mode.failover_active and not force:
        return {"ok": True, "restored": False, "reason": "no active failover", "intent": asdict(mode)}

    ts = now or datetime.now(timezone.utc)
    if not force and mode.failover_until:
        try:
            until_dt = datetime.fromisoformat(mode.failover_until)
            if until_dt.tzinfo is None:
                until_dt = until_dt.replace(tzinfo=timezone.utc)
            if ts < until_dt:
                return {
                    "ok": True,
                    "restored": False,
                    "reason": "cooldown active",
                    "failover_until": mode.failover_until,
                    "intent": asdict(mode),
                }
        except ValueError:
            pass

    mode.provider = "gemini"
    mode.failover_active = False
    mode.failover_until = ""
    save_intent(mode, intent_path)
    res = apply_intent(
        mode,
        env_get=env_get,
        env_set=env_set,
        state_file=state_file,
        broadcast=broadcast,
    )
    res["restored"] = True
    return res


# --- CLI ---------------------------------------------------------------------------


def add_arguments(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="ag_action", required=True)

    p_show = sub.add_parser("show", help="show declared intent and live Antigravity runtime/provider")
    p_show.add_argument("--json", action="store_true")

    p_chk = sub.add_parser("check", help="0 if live host matches intent, 1 if drifted")
    p_chk.add_argument("--json", action="store_true")

    p_set = sub.add_parser("set", help="toggle runtime (awnix|windows) and/or provider (gemini|fusion|local)")
    p_set.add_argument("--runtime", choices=RUNTIMES)
    p_set.add_argument("--distro", help="WSL distro name for awnix runtime (default: awnix)")
    p_set.add_argument("--ls-port", type=int, help="pinned JETSKI_LS_PORT in WSL mode (default: 47981)")
    p_set.add_argument("--provider", choices=PROVIDERS)
    p_set.add_argument("--gateway-url", help="local OpenAI/GenAI gateway URL (default: http://127.0.0.1:8287)")
    p_set.add_argument("--wire-protocol", choices=WIRE_PROTOCOLS)
    p_set.add_argument("--models", help="optional comma-separated AGY_LLM_GATEWAY_MODELS")
    p_set.add_argument("--failover", choices=("on", "off"), help="auto-failover to local on QUOTA_EXHAUSTED")
    p_set.add_argument("--cooldown-minutes", type=int, help="minutes before auto-restoring gemini (default: 60)")
    p_set.add_argument("--no-apply", action="store_true", help="write intent only without modifying host env")
    p_set.add_argument("--dry-run", action="store_true")
    p_set.add_argument("--json", action="store_true")

    p_app = sub.add_parser("apply", help="reconcile live Antigravity env + wsl_state.json to intent")
    p_app.add_argument("--dry-run", action="store_true")
    p_app.add_argument("--json", action="store_true")

    p_fo = sub.add_parser("failover", help="trigger or restore automatic quota failover (gemini <-> local)")
    p_fo.add_argument("--reason", default="QUOTA_EXHAUSTED")
    p_fo.add_argument("--restore", action="store_true", help="immediately restore provider=gemini")
    p_fo.add_argument("--check-restore", action="store_true", help="restore provider=gemini only if cooldown expired")
    p_fo.add_argument("--json", action="store_true")


def cmd_antigravity(args: argparse.Namespace) -> int:
    action = getattr(args, "ag_action", "show")
    as_json = bool(getattr(args, "json", False))

    if action == "show":
        mode, src = load_intent()
        chk = check_drift(mode)
        payload = {"source": src, **chk}
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            live = chk["live"]
            print(f"intent ({src}): runtime={mode.runtime} (distro={mode.distro}, ls_port={mode.ls_port}) "
                  f"provider={mode.provider} (gateway={mode.gateway_url}, wire={mode.wire_protocol})")
            print(f"live:   runtime={live['effective_runtime']} (distro={live['effective_distro'] or 'none'}, "
                  f"ls_port={live['env'][ENV_LS_PORT] or 'dynamic'}) "
                  f"provider={live['effective_provider']} (gateway={live['env'][ENV_GW_URL] or 'google-oauth'})")
            if chk["drift"]:
                print(f"drift:  {len(chk['drift'])} field(s) out of sync (run `awsettings antigravity apply`)")
            else:
                print("drift:  none (in sync)")
        return 0

    if action == "check":
        mode, src = load_intent()
        chk = check_drift(mode)
        if as_json:
            print(json.dumps({"source": src, **chk}, indent=2))
        elif chk["ok"]:
            print(f"antigravity mode ok: runtime={mode.runtime} provider={mode.provider}")
        else:
            for d in chk["drift"]:
                print(f"DRIFT {d['kind']} {d.get('key') or d.get('path')}: "
                      f"actual={d['actual']!r} expected={d['expected']!r}")
        return 0 if chk["ok"] else 1

    if action == "set":
        mode, _ = load_intent()
        if getattr(args, "runtime", None):
            mode.runtime = args.runtime
        if getattr(args, "distro", None):
            mode.distro = args.distro
        if getattr(args, "ls_port", None) is not None:
            mode.ls_port = int(args.ls_port)
        if getattr(args, "provider", None):
            mode.provider = args.provider
        if getattr(args, "gateway_url", None):
            mode.gateway_url = args.gateway_url
        if getattr(args, "wire_protocol", None):
            mode.wire_protocol = args.wire_protocol
        if getattr(args, "models", None) is not None:
            mode.models = args.models
        if getattr(args, "failover", None):
            mode.failover = args.failover == "on"
        if getattr(args, "cooldown_minutes", None) is not None:
            mode.failover_cooldown_minutes = int(args.cooldown_minutes)
        if getattr(args, "provider", None) == "gemini":
            mode.failover_active = False
            mode.failover_until = ""
        try:
            mode.validate()
        except ValueError as exc:
            if as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"invalid antigravity setting: {exc}", file=sys.stderr)
            return 2
        dry = bool(getattr(args, "dry_run", False))
        saved_path = str(mode_intent_path())
        if not dry:
            saved_path = str(save_intent(mode))
        if getattr(args, "no_apply", False):
            out = {"ok": True, "saved": saved_path, "applied": False, "intent": asdict(mode)}
            print(json.dumps(out, indent=2) if as_json else f"saved intent -> {saved_path}")
            return 0
        res = apply_intent(mode, dry_run=dry)
        res["saved"] = saved_path
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            verb = "would apply" if dry else "applied"
            print(f"{verb} antigravity mode: runtime={mode.runtime} provider={mode.provider} "
                  f"({len(res['changes'])} change(s))")
            if res.get("relaunch_required"):
                print("note: quit & reopen Antigravity (including tray icon) for the change to take effect")
        return 0 if res["ok"] else 1

    if action == "apply":
        mode, _ = load_intent()
        dry = bool(getattr(args, "dry_run", False))
        res = apply_intent(mode, dry_run=dry)
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            verb = "would apply" if dry else "applied"
            print(f"{verb} antigravity mode: runtime={mode.runtime} provider={mode.provider} "
                  f"({len(res['changes'])} change(s))")
            if res.get("relaunch_required"):
                print("note: quit & reopen Antigravity (including tray icon) for the change to take effect")
        return 0 if res["ok"] else 1

    if action == "failover":
        if getattr(args, "restore", False) or getattr(args, "check_restore", False):
            res = maybe_restore_primary(force=bool(getattr(args, "restore", False)))
        else:
            res = trigger_failover(reason=str(getattr(args, "reason", "QUOTA_EXHAUSTED")))
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            if res.get("triggered"):
                print(f"failover triggered ({res['reason']}): provider -> {res['intent']['provider']} until {res['failover_until']} (relaunch Antigravity)")
            elif res.get("restored"):
                print("failover restored: provider -> gemini (relaunch Antigravity)")
            else:
                print(f"failover no-op: {res.get('reason', 'unchanged')}")
        return 0 if res["ok"] else 1

    return 2


def self_test() -> list[str]:
    """Offline proof of awnix<->windows and gemini<->local toggles (zero host writes)."""
    problems: list[str] = []
    store_env: dict[str, str] = {}

    def _get(k: str) -> str:
        return store_env.get(k, "")

    def _set(k: str, v: Optional[str]) -> None:
        if v is None or v == "":
            store_env.pop(k, None)
        else:
            store_env[k] = v

    with tempfile.TemporaryDirectory(prefix="awsettings-ag-test-") as td:
        root = Path(td)
        intent_p = root / "antigravity-mode.json"
        state_p = root / "wsl_state.json"

        # 1. Apply awnix + local -> env + wsl_state match, zero drift
        m1 = AntigravityMode(runtime="awnix", distro="awnix", ls_port=47981, provider="local")
        save_intent(m1, intent_p)
        loaded, _ = load_intent(intent_p)
        if loaded != m1:
            problems.append("save/load intent round-trip mismatch")
        r1 = apply_intent(m1, env_get=_get, env_set=_set, state_file=state_p, broadcast=False)
        if not r1["ok"] or store_env.get(ENV_WSL_DISTRO) != "awnix" or store_env.get(ENV_LS_PORT) != "47981":
            problems.append(f"awnix+local apply failed: {r1}")
        if store_env.get(ENV_GW_URL) != DEFAULT_GATEWAY_URL or store_env.get(ENV_GW_PROTOCOL) != "openai":
            problems.append(f"local provider env not set: {store_env}")
        if not check_drift(m1, env_get=_get, state_file=state_p)["ok"]:
            problems.append("drift remained after awnix+local apply")

        # 2. Toggle to windows + gemini -> clears WSL distro, LS port, and gateway vars
        m2 = AntigravityMode(runtime="windows", provider="gemini")
        if check_drift(m2, env_get=_get, state_file=state_p)["ok"]:
            problems.append("drift check missed runtime+provider flip")
        r2 = apply_intent(m2, env_get=_get, env_set=_set, state_file=state_p, broadcast=False)
        if not r2["ok"] or store_env:
            problems.append(f"windows+gemini did not clear managed env: {store_env}")
        if json.loads(state_p.read_text(encoding="utf-8")).get("distro") != "":
            problems.append("windows mode did not clear wsl_state.json distro")

        # 3. Automatic quota failover: trigger (gemini -> fusion) -> hold during cooldown -> auto-restore after cooldown
        t0 = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
        m3 = AntigravityMode(runtime="awnix", provider="gemini", failover=True, failover_cooldown_minutes=60)
        save_intent(m3, intent_p)
        apply_intent(m3, env_get=_get, env_set=_set, state_file=state_p, broadcast=False)
        fo = trigger_failover(
            "QUOTA_EXHAUSTED",
            intent_path=intent_p,
            env_get=_get,
            env_set=_set,
            state_file=state_p,
            now=t0,
            broadcast=False,
        )
        if not fo.get("triggered") or store_env.get(ENV_GW_URL) != DEFAULT_GATEWAY_URL or "aither-fusion" not in store_env.get(ENV_GW_MODELS, ""):
            problems.append(f"failover trigger did not switch to fusion: {fo}")
        mid = maybe_restore_primary(
            intent_path=intent_p,
            env_get=_get,
            env_set=_set,
            state_file=state_p,
            now=t0 + timedelta(minutes=30),
            broadcast=False,
        )
        if mid.get("restored"):
            problems.append("failover restored early before cooldown expired")
        end = maybe_restore_primary(
            intent_path=intent_p,
            env_get=_get,
            env_set=_set,
            state_file=state_p,
            now=t0 + timedelta(minutes=61),
            broadcast=False,
        )
        if not end.get("restored") or store_env.get(ENV_GW_URL):
            problems.append(f"failover did not auto-restore to gemini after cooldown: {end}")

    return problems
