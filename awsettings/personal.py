"""``awsettings personal`` -- capture, manage, and sync your personal-hub domains.

    awsettings personal status [--json]
    awsettings personal capture [--browsers] [--proton] [--notes] [--dry-run] [--json]
    awsettings personal fav add <url> --title <title> [--folder <f>] [--tag <t>]
    awsettings personal fav list [query] [--all-bookmarks] [--json]
    awsettings personal rolodex add <name> [--email ...] [--phone ...] [--org ...]
    awsettings personal rolodex import-vcf <file.vcf> [--dry-run]
    awsettings personal rolodex find [query] [--json]
    awsettings personal note pin <title> <body> [--tag ...]
    awsettings personal note list [query] [--json]
    awsettings personal files add <name> --path <dir> [--provider ...] [--remote ...]
    awsettings personal files list [--json]
    awsettings personal sync [--push | --pull] [--capture] [--dry-run]

SECURITY BOUNDARY (Rule #1 stays unbroken):
  * ``awsettings`` syncs signed, NON-SECRET portable state: browser bookmarks,
    favorites, search engines, extensions, rolodex contacts, Proton suite
    pointers, Obsidian/notes manifests, synced folder roots, and vault pointers.
  * Passwords, usernames, TOTP seeds, browser cookies/sessions, Login Data DBs,
    and Proton private keys/exports are NEVER read or written here. Credentials
    belong in the encrypted trust plane (``UserLockbox`` / E2EE vault); the
    ``vault`` domain carries only non-secret pointer metadata.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core import merge, redact, strip_userinfo
from .domains import (
    browser_settings_path,
    files_manifest_path,
    get_domain,
    notes_manifest_path,
    proton_config_path,
    rolodex_path,
    vault_manifest_path,
)
from .store import read_json, write_json

PERSONAL_DOMAINS: tuple[str, ...] = (
    "browser",
    "rolodex",
    "proton",
    "notes",
    "files",
    "vault",
)

_WINDOWS_SYSTEM_USERS = frozenset({
    "public",
    "default",
    "default user",
    "all users",
    "defaultapppool",
    "wdagutilityaccount",
})

_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_SAFE_URL_SCHEMES = ("http://", "https://")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(text: str, *, fallback: str = "item") -> str:
    s = _SLUG_RE.sub("-", (text or "").strip().lower()).strip("-_")
    return (s or fallback)[:64]


def _stable_id(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _clean_url(url: Any) -> str:
    """Return an http/https URL stripped of any embedded userinfo, else empty string."""
    if not isinstance(url, str):
        return ""
    u = url.strip()
    if not u.lower().startswith(_SAFE_URL_SCHEMES):
        return ""
    cleaned = strip_userinfo(u)
    return cleaned if isinstance(cleaned, str) else ""


def _is_wsl() -> bool:
    if sys.platform != "linux":
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False


def _detect_wsl_windows_user_dir() -> Path | None:
    """Locate the active Windows user profile when running under WSL2."""
    env_override = (os.environ.get("AWSETTINGS_WINDOWS_USER_DIR") or "").strip()
    if env_override:
        p = Path(env_override).expanduser()
        return p if p.is_dir() else None
    if not _is_wsl():
        return None
    current_user = (os.environ.get("USER") or "").strip().lower()
    candidates: list[Path] = []
    for users_root in (Path("/var/mnt/c/Users"), Path("/mnt/c/Users")):
        if not users_root.is_dir():
            continue
        try:
            entries = sorted(users_root.iterdir(), key=lambda x: x.name.lower())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            if entry.name.lower() in _WINDOWS_SYSTEM_USERS:
                continue
            if (entry / "AppData" / "Local").is_dir() or (entry / "AppData" / "Roaming").is_dir():
                candidates.append(entry)
        if candidates:
            break
    if not candidates:
        return None
    if current_user:
        for cand in candidates:
            if cand.name.lower() == current_user:
                return cand
    # Prefer a profile that already holds .awsettings or Edge/Chrome user data.
    for cand in candidates:
        if (cand / ".awsettings").is_dir():
            return cand
    return candidates[0]


def discover_platform_roots(
    *,
    home: Path | None = None,
    windows_user_dir: Path | None = None,
) -> dict[str, list[Path]]:
    """Return existing platform app-data roots grouped by kind (local, roaming, config).

    No hard-coded usernames or drive letters. Supports native Windows, macOS,
    Linux, and WSL2 bridging the host Windows AppData tree.
    """
    local_roots: list[Path] = []
    roaming_roots: list[Path] = []
    config_roots: list[Path] = []

    def _add(target: list[Path], p: Path | None) -> None:
        if p is None:
            return
        try:
            resolved = p.expanduser()
        except RuntimeError:
            return
        if resolved.is_dir() and resolved not in target:
            target.append(resolved)

    win_dir = windows_user_dir
    if win_dir is None:
        env_win = (os.environ.get("AWSETTINGS_WINDOWS_USER_DIR") or "").strip()
        if env_win:
            win_dir = Path(env_win).expanduser()
        elif sys.platform == "win32":
            _add(local_roots, Path(os.environ["LOCALAPPDATA"]) if os.environ.get("LOCALAPPDATA") else None)
            _add(roaming_roots, Path(os.environ["APPDATA"]) if os.environ.get("APPDATA") else None)
        else:
            win_dir = _detect_wsl_windows_user_dir()

    if win_dir is not None:
        _add(local_roots, win_dir / "AppData" / "Local")
        _add(roaming_roots, win_dir / "AppData" / "Roaming")

    h = home or Path.home()
    if sys.platform == "darwin":
        _add(config_roots, h / "Library" / "Application Support")
    else:
        xdg = (os.environ.get("XDG_CONFIG_HOME") or "").strip()
        _add(config_roots, Path(xdg) if xdg else h / ".config")
        _add(config_roots, h / ".mozilla")

    return {
        "local": local_roots,
        "roaming": roaming_roots,
        "config": config_roots,
    }


# ------------------------------------------------------------------ browsers


_CHROMIUM_SPECS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("chrome", (
        ("local", "Google/Chrome/User Data"),
        ("config", "google-chrome"),
        ("config", "Google/Chrome"),
    )),
    ("edge", (
        ("local", "Microsoft/Edge/User Data"),
        ("config", "microsoft-edge"),
        ("config", "Microsoft Edge"),
    )),
    ("brave", (
        ("local", "BraveSoftware/Brave-Browser/User Data"),
        ("config", "BraveSoftware/Brave-Browser"),
    )),
    ("vivaldi", (
        ("local", "Vivaldi/User Data"),
        ("config", "vivaldi"),
        ("config", "Vivaldi"),
    )),
    ("chromium", (
        ("local", "Chromium/User Data"),
        ("config", "chromium"),
        ("config", "Chromium"),
    )),
)


def _walk_chromium_bookmarks(
    node: Any,
    folder_parts: list[str],
    browser_name: str,
    profile_name: str,
    out: dict[str, dict[str, Any]],
) -> None:
    if not isinstance(node, dict):
        return
    ntype = node.get("type")
    if ntype == "url":
        url = _clean_url(node.get("url"))
        if not url:
            return
        folder = "/".join(p for p in folder_parts if p) or "other"
        title = str(node.get("name") or url).strip()[:200]
        bid = _stable_id("bm", f"{folder.lower()}\n{url.lower()}")
        out[bid] = {
            "title": title,
            "url": url,
            "folder": folder,
            "source_browser": browser_name,
            "profile": profile_name,
        }
        return
    children = node.get("children")
    if isinstance(children, list):
        name = str(node.get("name") or "").strip()
        next_parts = folder_parts + ([name] if name and not folder_parts else ([name] if name else []))
        for child in children:
            _walk_chromium_bookmarks(child, next_parts, browser_name, profile_name, out)


def _parse_chromium_profile(
    profile_dir: Path,
    browser_name: str,
    profile_name: str,
) -> tuple[dict[str, dict[str, Any]], list[str], dict[str, Any]]:
    """Read ONLY portable bookmarks + non-secret preferences from one Chromium profile."""
    bookmarks: dict[str, dict[str, Any]] = {}
    extensions: list[str] = []
    prefs_out: dict[str, Any] = {}

    bm_file = profile_dir / "Bookmarks"
    if bm_file.is_file():
        try:
            raw = json.loads(bm_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            raw = {}
        roots = raw.get("roots") if isinstance(raw, dict) else None
        if isinstance(roots, dict):
            for root_name, root_node in sorted(roots.items()):
                if not isinstance(root_node, dict):
                    continue
                for child in root_node.get("children") or []:
                    _walk_chromium_bookmarks(
                        child, [str(root_name)], browser_name, profile_name, bookmarks
                    )

    pref_file = profile_dir / "Preferences"
    if pref_file.is_file():
        try:
            raw_prefs = json.loads(pref_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            raw_prefs = {}
        if isinstance(raw_prefs, dict):
            hp = _clean_url(raw_prefs.get("homepage"))
            if hp:
                prefs_out["homepage"] = hp
            if isinstance(raw_prefs.get("enable_do_not_track"), bool):
                prefs_out["do_not_track"] = raw_prefs["enable_do_not_track"]
            sess = raw_prefs.get("session")
            if isinstance(sess, dict) and isinstance(sess.get("startup_urls"), list):
                urls = [_clean_url(u) for u in sess["startup_urls"]]
                urls = [u for u in urls if u]
                if urls:
                    prefs_out["startup_urls"] = sorted(set(urls))
            ext_block = raw_prefs.get("extensions")
            ext_settings = ext_block.get("settings") if isinstance(ext_block, dict) else None
            if isinstance(ext_settings, dict):
                for ext_id, meta in sorted(ext_settings.items()):
                    if not isinstance(ext_id, str) or not isinstance(meta, dict):
                        continue
                    # Skip built-in component extensions (location 5 or 10).
                    if meta.get("location") in (5, 10):
                        continue
                    manifest = meta.get("manifest")
                    name = manifest.get("name") if isinstance(manifest, dict) else ""
                    if not isinstance(name, str) or not name.strip() or name.startswith("__MSG_"):
                        continue
                    entry = f"{browser_name}:{ext_id}:{name.strip()[:80]}"
                    if entry not in extensions:
                        extensions.append(entry)

    return bookmarks, extensions, prefs_out


def _parse_firefox_profile(profile_dir: Path) -> dict[str, dict[str, Any]]:
    """Read bookmarks from a Firefox places.sqlite via a temp copy (never locks live DB)."""
    db_src = profile_dir / "places.sqlite"
    if not db_src.is_file():
        return {}
    bookmarks: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="awsettings-ff-") as td:
        db_copy = Path(td) / "places.sqlite"
        try:
            shutil.copy2(db_src, db_copy)
        except OSError:
            return {}
        try:
            conn = sqlite3.connect(f"file:{db_copy}?mode=ro", uri=True)
            try:
                cur = conn.execute(
                    "SELECT b.title, p.url, parent.title "
                    "FROM moz_bookmarks b "
                    "JOIN moz_places p ON b.fk = p.id "
                    "LEFT JOIN moz_bookmarks parent ON b.parent = parent.id "
                    "WHERE b.type = 1"
                )
                for title, url, folder in cur.fetchall():
                    clean = _clean_url(url)
                    if not clean:
                        continue
                    folder_name = str(folder or "firefox").strip() or "firefox"
                    bid = _stable_id("bm", f"{folder_name.lower()}\n{clean.lower()}")
                    bookmarks[bid] = {
                        "title": str(title or clean).strip()[:200],
                        "url": clean,
                        "folder": folder_name,
                        "source_browser": "firefox",
                        "profile": profile_dir.name,
                    }
            finally:
                conn.close()
        except sqlite3.Error:
            return {}
    return bookmarks


def capture_browsers(
    *,
    target: Path | None = None,
    roots: dict[str, list[Path]] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Capture portable bookmarks, favorites, extensions, and preferences into browser.json."""
    dest = target or browser_settings_path()
    plat = roots or discover_platform_roots()
    current = read_json(dest)

    bookmarks = dict(current.get("bookmarks")) if isinstance(current.get("bookmarks"), dict) else {}
    favorites = dict(current.get("favorites")) if isinstance(current.get("favorites"), dict) else {}
    extensions = list(current.get("extensions")) if isinstance(current.get("extensions"), list) else []
    preferences = dict(current.get("preferences")) if isinstance(current.get("preferences"), dict) else {}
    detected_browsers: list[str] = []
    added_bookmarks = 0
    added_favorites = 0
    added_extensions = 0

    for browser_name, candidates in _CHROMIUM_SPECS:
        for root_kind, rel in candidates:
            for base in plat.get(root_kind, []):
                user_data = base / rel
                if not user_data.is_dir():
                    continue
                profile_dirs = [
                    p for p in sorted(user_data.iterdir(), key=lambda x: x.name.lower())
                    if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))
                ]
                if not profile_dirs and (user_data / "Bookmarks").is_file():
                    profile_dirs = [user_data]
                if profile_dirs and browser_name not in detected_browsers:
                    detected_browsers.append(browser_name)
                for pdir in profile_dirs:
                    bms, exts, prefs = _parse_chromium_profile(pdir, browser_name, pdir.name)
                    for bid, rec in bms.items():
                        if bid not in bookmarks:
                            added_bookmarks += 1
                        bookmarks[bid] = {**bookmarks.get(bid, {}), **rec}
                        if rec.get("folder") == "bookmark_bar":
                            fid = _stable_id("fav", rec["url"].lower())
                            if fid not in favorites:
                                favorites[fid] = {
                                    "title": rec["title"],
                                    "url": rec["url"],
                                    "folder": "bookmark_bar",
                                    "tags": [browser_name],
                                    "pinned": True,
                                }
                                added_favorites += 1
                    for ext in exts:
                        if ext not in extensions:
                            extensions.append(ext)
                            added_extensions += 1
                    for pk, pv in prefs.items():
                        preferences.setdefault(pk, pv)

    # Firefox profiles
    for root_kind, rel in (
        ("roaming", "Mozilla/Firefox/Profiles"),
        ("config", "firefox"),
        ("config", "Firefox/Profiles"),
    ):
        for base in plat.get(root_kind, []):
            ff_root = base / rel
            if not ff_root.is_dir():
                continue
            for pdir in sorted(ff_root.iterdir(), key=lambda x: x.name.lower()):
                if not pdir.is_dir() or not (pdir / "places.sqlite").is_file():
                    continue
                if "firefox" not in detected_browsers:
                    detected_browsers.append("firefox")
                bms = _parse_firefox_profile(pdir)
                for bid, rec in bms.items():
                    if bid not in bookmarks:
                        added_bookmarks += 1
                    bookmarks[bid] = {**bookmarks.get(bid, {}), **rec}

    bm_digest = hashlib.sha256(
        json.dumps(bookmarks, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    updated = {
        **current,
        "version": current.get("version", 1),
        "default_browser": current.get("default_browser") or (detected_browsers[0] if detected_browsers else ""),
        "favorites": favorites,
        "bookmarks": bookmarks,
        "bookmarks_summary": {
            "count": len(bookmarks),
            "browsers": sorted(set(detected_browsers)),
            "digest": bm_digest,
        },
        "extensions": sorted(set(extensions)),
        "preferences": preferences,
    }
    if not dry_run:
        write_json(dest, updated)
    return {
        "domain": "browser",
        "path": str(dest),
        "detected_browsers": detected_browsers,
        "bookmarks_total": len(bookmarks),
        "bookmarks_added": added_bookmarks,
        "favorites_total": len(favorites),
        "favorites_added": added_favorites,
        "extensions_total": len(updated["extensions"]),
        "extensions_added": added_extensions,
        "dry_run": dry_run,
    }


# ------------------------------------------------------------------ proton + vault pointer


_PROTON_APP_PROBES: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("proton_pass", (
        ("local", "ProtonPass"),
        ("local", "Proton Pass"),
        ("roaming", "Proton Pass"),
        ("roaming", "ProtonPass"),
        ("config", "Proton Pass"),
    )),
    ("proton_mail", (
        ("local", "proton_mail"),
        ("local", "Proton Mail"),
        ("roaming", "Proton Mail"),
        ("roaming", "proton_mail"),
        ("config", "Proton Mail"),
    )),
    ("proton_meet", (
        ("local", "proton_meet"),
        ("local", "Proton Meet"),
        ("roaming", "Proton Meet"),
        ("roaming", "proton_meet"),
        ("config", "Proton Meet"),
    )),
    ("proton_authenticator", (
        ("local", "me.proton.authenticator"),
        ("roaming", "me.proton.authenticator"),
        ("config", "me.proton.authenticator"),
    )),
    ("proton_drive", (
        ("local", "Proton/Proton Drive"),
        ("local", "ProtonDrive"),
        ("roaming", "Proton Drive"),
        ("config", "Proton/Drive"),
    )),
    ("proton_vpn", (
        ("local", "Proton/Proton VPN"),
        ("local", "ProtonVPN"),
        ("roaming", "Proton VPN"),
        ("config", "Proton/VPN"),
    )),
    ("proton_bridge", (
        ("local", "protonmail"),
        ("roaming", "protonmail"),
        ("roaming", "Proton AG"),
        ("config", "protonmail"),
    )),
)


def capture_proton(
    *,
    target: Path | None = None,
    vault_target: Path | None = None,
    roots: dict[str, list[Path]] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Detect installed Proton suite apps (directory existence only -- never reads creds)."""
    dest = target or proton_config_path()
    vdest = vault_target or vault_manifest_path()
    plat = roots or discover_platform_roots()
    current = read_json(dest)

    apps = dict(current.get("apps")) if isinstance(current.get("apps"), dict) else {}
    detected: list[str] = []
    for app_key, probes in _PROTON_APP_PROBES:
        found = False
        for root_kind, rel in probes:
            for base in plat.get(root_kind, []):
                if (base / rel).exists():
                    found = True
                    break
            if found:
                break
        if found:
            apps[app_key] = True
            detected.append(app_key)

    pass_sync = dict(current.get("pass_sync")) if isinstance(current.get("pass_sync"), dict) else {}
    if apps.get("proton_pass"):
        pass_sync.setdefault("mode", "hybrid-lockbox")
        pass_sync.setdefault("ingest_format", "proton-pass-json")

    drive = dict(current.get("drive")) if isinstance(current.get("drive"), dict) else {}
    drive.setdefault("provider", "proton-drive")

    updated = {
        **current,
        "version": current.get("version", 1),
        "apps": apps,
        "pass_sync": pass_sync,
        "drive": drive,
    }
    if not dry_run:
        write_json(dest, updated)

    # Also ensure vault.json pointer manifest stays in sync (non-secret metadata only).
    vcur = read_json(vdest)
    sources = list(vcur.get("sources")) if isinstance(vcur.get("sources"), list) else []
    if apps.get("proton_pass") and "proton-pass" not in sources:
        sources.append("proton-pass")
    surfaces = list(vcur.get("autofill_surfaces")) if isinstance(vcur.get("autofill_surfaces"), list) else []
    for s in ("cli", "awconnect", "android", "veil"):
        if s not in surfaces:
            surfaces.append(s)
    vupd = {
        **vcur,
        "version": vcur.get("version", 1),
        "provider": vcur.get("provider") or "hybrid-lockbox",
        "cipher": vcur.get("cipher") or "aes-256-gcm",
        "sources": sorted(set(sources)),
        "autofill_surfaces": sorted(set(surfaces)),
    }
    if not dry_run:
        write_json(vdest, vupd)

    return {
        "domain": "proton",
        "path": str(dest),
        "vault_path": str(vdest),
        "detected_apps": detected,
        "dry_run": dry_run,
    }


# ------------------------------------------------------------------ notes (Obsidian + Strata)


def capture_notes(
    *,
    target: Path | None = None,
    roots: dict[str, list[Path]] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Capture Obsidian vaults into notes.json (names travel; local_paths stay home)."""
    dest = target or notes_manifest_path()
    plat = roots or discover_platform_roots()
    current = read_json(dest)

    vaults = dict(current.get("vaults")) if isinstance(current.get("vaults"), dict) else {}
    local_paths = dict(current.get("local_paths")) if isinstance(current.get("local_paths"), dict) else {}
    detected_vaults: list[str] = []

    for root_kind, rel in (
        ("roaming", "obsidian/obsidian.json"),
        ("config", "obsidian/obsidian.json"),
    ):
        for base in plat.get(root_kind, []):
            cfg = base / rel
            if not cfg.is_file():
                continue
            try:
                raw = json.loads(cfg.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            raw_vaults = raw.get("vaults") if isinstance(raw, dict) else None
            if not isinstance(raw_vaults, dict):
                continue
            for _vid, meta in raw_vaults.items():
                if not isinstance(meta, dict):
                    continue
                raw_path = str(meta.get("path") or "").strip()
                if not raw_path:
                    continue
                # Extract only the vault folder basename for portable metadata.
                basename = raw_path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
                slug = _slug(basename, fallback="vault")
                prior = vaults.get(slug) if isinstance(vaults.get(slug), dict) else {}
                vaults[slug] = {
                    "name": prior.get("name") or basename,
                    "kind": "obsidian",
                    "enabled": True,
                    **{k: v for k, v in prior.items() if k not in ("name", "kind", "enabled")},
                }
                # Machine-local filesystem path stays strictly in local_paths (never synced).
                local_paths[slug] = raw_path
                if slug not in detected_vaults:
                    detected_vaults.append(slug)

    strata_sync = dict(current.get("strata_sync")) if isinstance(current.get("strata_sync"), dict) else {}
    strata_sync.setdefault("enabled", True)

    updated = {
        **current,
        "version": current.get("version", 1),
        "default_backend": current.get("default_backend") or ("obsidian" if vaults else "strata"),
        "vaults": vaults,
        "local_paths": local_paths,
        "strata_sync": strata_sync,
    }
    if not dry_run:
        write_json(dest, updated)
    return {
        "domain": "notes",
        "path": str(dest),
        "detected_vaults": detected_vaults,
        "vaults_total": len(vaults),
        "pinned_notes_total": len(current.get("pinned_notes") or {}) if isinstance(current.get("pinned_notes"), dict) else 0,
        "dry_run": dry_run,
    }


# ------------------------------------------------------------------ rolodex + vCard


def _unfold_vcard_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw.startswith((" ", "\t")) and out:
            out[-1] += raw[1:]
        else:
            out.append(raw)
    return out


def _vcard_unescape(val: str) -> str:
    return (
        val.replace("\\n", "\n")
        .replace("\\N", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
        .strip()
    )


def parse_vcard_text(text: str) -> list[dict[str, Any]]:
    """Pure-stdlib vCard 3.0/4.0 parser (Proton Contacts, Apple, Google, Android)."""
    contacts: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None

    for line in _unfold_vcard_lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        upper = stripped.upper()
        if upper == "BEGIN:VCARD":
            cur = {
                "display_name": "",
                "emails": [],
                "phones": [],
                "org": "",
                "role": "",
                "website": "",
                "tags": [],
                "note": "",
                "handles": {},
                "source": "vcard",
            }
            continue
        if upper == "END:VCARD":
            if cur and (cur["display_name"] or cur["emails"] or cur["phones"]):
                if not cur["display_name"]:
                    cur["display_name"] = (cur["emails"] or cur["phones"])[0]
                contacts.append(cur)
            cur = None
            continue
        if cur is None or ":" not in stripped:
            continue
        prop, raw_val = stripped.split(":", 1)
        val = _vcard_unescape(raw_val)
        if not val:
            continue
        # Strip vCard group prefix (e.g. item1.EMAIL) and parameters (;TYPE=...).
        prop_head = prop.split(";", 1)[0].rsplit(".", 1)[-1].upper()
        if prop_head == "FN":
            cur["display_name"] = val[:160]
        elif prop_head == "N" and not cur["display_name"]:
            parts = [p.strip() for p in val.split(";") if p.strip()]
            if parts:
                cur["display_name"] = " ".join(reversed(parts[:2]))[:160]
        elif prop_head == "EMAIL":
            email = val.lower()
            if email not in cur["emails"]:
                cur["emails"].append(email)
        elif prop_head == "TEL":
            if val not in cur["phones"]:
                cur["phones"].append(val)
        elif prop_head == "ORG":
            cur["org"] = val.replace(";", " / ").strip()[:160]
        elif prop_head == "TITLE":
            cur["role"] = val[:160]
        elif prop_head == "URL":
            clean = _clean_url(val)
            if clean:
                cur["website"] = clean
        elif prop_head == "CATEGORIES":
            for tag in val.split(","):
                t = tag.strip().lower()
                if t and t not in cur["tags"]:
                    cur["tags"].append(t)
        elif prop_head == "NOTE":
            cur["note"] = val[:500]
        elif prop_head == "NICKNAME":
            cur["handles"]["nickname"] = val[:80]
    return contacts


def upsert_contact(
    display_name: str,
    *,
    emails: list[str] | None = None,
    phones: list[str] | None = None,
    org: str = "",
    role: str = "",
    website: str = "",
    handles: dict[str, str] | None = None,
    tags: list[str] | None = None,
    note: str = "",
    source: str = "cli",
    target: Path | None = None,
    dry_run: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Upsert one contact into rolodex.json, unioning emails/phones/tags/handles."""
    dest = target or rolodex_path()
    data = read_json(dest)
    contacts = dict(data.get("contacts")) if isinstance(data.get("contacts"), dict) else {}

    norm_emails = sorted({e.strip().lower() for e in (emails or []) if e and e.strip()})
    norm_phones = sorted({p.strip() for p in (phones or []) if p and p.strip()})
    norm_tags = sorted({t.strip().lower() for t in (tags or []) if t and t.strip()})
    identity = norm_emails[0] if norm_emails else display_name.strip().lower()
    cid = _stable_id("ct", identity)

    prior = contacts.get(cid) if isinstance(contacts.get(cid), dict) else {}
    merged_handles = dict(prior.get("handles")) if isinstance(prior.get("handles"), dict) else {}
    for hk, hv in (handles or {}).items():
        if hk and hv:
            merged_handles[str(hk).strip().lower()] = str(hv).strip()

    record: dict[str, Any] = {
        "display_name": display_name.strip() or prior.get("display_name", ""),
        "emails": sorted(set(prior.get("emails") or []) | set(norm_emails)),
        "phones": sorted(set(prior.get("phones") or []) | set(norm_phones)),
        "org": org.strip() or prior.get("org", ""),
        "role": role.strip() or prior.get("role", ""),
        "website": _clean_url(website) or prior.get("website", ""),
        "handles": merged_handles,
        "tags": sorted(set(prior.get("tags") or []) | set(norm_tags)),
        "note": note.strip() or prior.get("note", ""),
        "source": source or prior.get("source", "cli"),
        "updated_at": _utc_now(),
    }
    contacts[cid] = record
    updated = {**data, "version": data.get("version", 1), "contacts": contacts}
    if not dry_run:
        write_json(dest, updated)
    return cid, record


def import_vcard_file(
    vcf_path: Path,
    *,
    target: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Import contacts from a .vcf file into rolodex.json."""
    text = Path(vcf_path).read_text(encoding="utf-8", errors="replace")
    parsed = parse_vcard_text(text)
    imported_ids: list[str] = []
    dest = target or rolodex_path()
    data = read_json(dest)
    contacts = dict(data.get("contacts")) if isinstance(data.get("contacts"), dict) else {}

    for item in parsed:
        norm_emails = sorted({e.strip().lower() for e in item.get("emails") or [] if e.strip()})
        identity = norm_emails[0] if norm_emails else item["display_name"].strip().lower()
        cid = _stable_id("ct", identity)
        prior = contacts.get(cid) if isinstance(contacts.get(cid), dict) else {}
        merged_handles = {
            **(prior.get("handles") if isinstance(prior.get("handles"), dict) else {}),
            **(item.get("handles") if isinstance(item.get("handles"), dict) else {}),
        }
        contacts[cid] = {
            "display_name": item["display_name"] or prior.get("display_name", ""),
            "emails": sorted(set(prior.get("emails") or []) | set(norm_emails)),
            "phones": sorted(set(prior.get("phones") or []) | set(item.get("phones") or [])),
            "org": item.get("org") or prior.get("org", ""),
            "role": item.get("role") or prior.get("role", ""),
            "website": item.get("website") or prior.get("website", ""),
            "handles": merged_handles,
            "tags": sorted(set(prior.get("tags") or []) | set(item.get("tags") or [])),
            "note": item.get("note") or prior.get("note", ""),
            "source": "vcard",
            "updated_at": _utc_now(),
        }
        imported_ids.append(cid)

    if not dry_run:
        write_json(dest, {**data, "version": data.get("version", 1), "contacts": contacts})
    return {
        "imported": len(imported_ids),
        "total": len(contacts),
        "path": str(dest),
        "dry_run": dry_run,
    }


def search_rolodex(query: str = "", *, target: Path | None = None) -> list[tuple[str, dict[str, Any]]]:
    data = read_json(target or rolodex_path())
    contacts = data.get("contacts") if isinstance(data.get("contacts"), dict) else {}
    q = (query or "").strip().lower()
    hits: list[tuple[str, dict[str, Any]]] = []
    for cid, rec in sorted(contacts.items(), key=lambda kv: str((kv[1] or {}).get("display_name", "")).lower()):
        if not isinstance(rec, dict):
            continue
        if not q:
            hits.append((cid, rec))
            continue
        blob = " ".join([
            str(rec.get("display_name", "")),
            " ".join(rec.get("emails") or []),
            " ".join(rec.get("phones") or []),
            str(rec.get("org", "")),
            str(rec.get("role", "")),
            " ".join(rec.get("tags") or []),
            " ".join(f"{k}:{v}" for k, v in (rec.get("handles") or {}).items()),
            str(rec.get("note", "")),
        ]).lower()
        if q in blob:
            hits.append((cid, rec))
    return hits


# ------------------------------------------------------------------ favorites, notes, files helpers


def add_favorite(
    url: str,
    *,
    title: str = "",
    folder: str = "pinned",
    tags: list[str] | None = None,
    target: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    clean = _clean_url(url)
    if not clean:
        raise ValueError("favorite URL must start with http:// or https://")
    dest = target or browser_settings_path()
    data = read_json(dest)
    favorites = dict(data.get("favorites")) if isinstance(data.get("favorites"), dict) else {}
    fid = _stable_id("fav", clean.lower())
    prior = favorites.get(fid) if isinstance(favorites.get(fid), dict) else {}
    merged_tags = sorted(set(prior.get("tags") or []) | {t.strip().lower() for t in (tags or []) if t.strip()})
    rec = {
        "title": title.strip() or prior.get("title") or clean,
        "url": clean,
        "folder": folder.strip() or prior.get("folder") or "pinned",
        "tags": merged_tags,
        "pinned": True,
        "updated_at": _utc_now(),
    }
    favorites[fid] = rec
    write_json(dest, {**data, "version": data.get("version", 1), "favorites": favorites})
    return fid, rec


def pin_note(
    title: str,
    body: str,
    *,
    tags: list[str] | None = None,
    target: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    dest = target or notes_manifest_path()
    data = read_json(dest)
    pinned = dict(data.get("pinned_notes")) if isinstance(data.get("pinned_notes"), dict) else {}
    nid = _stable_id("note", title.strip().lower())
    rec = {
        "title": title.strip(),
        "body": body.strip(),
        "tags": sorted({t.strip().lower() for t in (tags or []) if t.strip()}),
        "updated_at": _utc_now(),
    }
    pinned[nid] = rec
    write_json(dest, {**data, "version": data.get("version", 1), "pinned_notes": pinned})
    return nid, rec


def add_sync_root(
    name: str,
    local_path: str,
    *,
    provider: str = "aithersync",
    remote_prefix: str = "",
    target: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    dest = target or files_manifest_path()
    data = read_json(dest)
    sync_roots = dict(data.get("sync_roots")) if isinstance(data.get("sync_roots"), dict) else {}
    local_mounts = dict(data.get("local_mounts")) if isinstance(data.get("local_mounts"), dict) else {}
    slug = _slug(name, fallback="root")
    rec = {
        "name": name.strip(),
        "provider": provider.strip().lower(),
        "remote_prefix": remote_prefix.strip() or f"drive/{slug}",
        "conflict_policy": "conflict-copy",
        "enabled": True,
    }
    sync_roots[slug] = rec
    # Machine-local filesystem path lives strictly in local_mounts (never synced).
    local_mounts[slug] = str(Path(local_path).expanduser())
    write_json(
        dest,
        {
            **data,
            "version": data.get("version", 1),
            "sync_roots": sync_roots,
            "local_mounts": local_mounts,
        },
    )
    return slug, rec


# ------------------------------------------------------------------ CLI wiring


def add_arguments(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="personal_cmd")

    p_stat = sub.add_parser("status", help="summarize all personal-hub domains")
    p_stat.add_argument("--json", action="store_true")

    p_cap = sub.add_parser("capture", help="capture local browser bookmarks, Proton apps, and Obsidian vaults")
    p_cap.add_argument("--browsers", action="store_true", help="capture only browser bookmarks/settings")
    p_cap.add_argument("--proton", action="store_true", help="capture only Proton suite pointers")
    p_cap.add_argument("--notes", action="store_true", help="capture only Obsidian/notes manifests")
    p_cap.add_argument("--dry-run", action="store_true")
    p_cap.add_argument("--json", action="store_true")

    p_fav = sub.add_parser("fav", help="manage cross-device favorites and bookmarks")
    fsub = p_fav.add_subparsers(dest="fav_cmd")
    p_fadd = fsub.add_parser("add", help="add or update a favorite URL")
    p_fadd.add_argument("url")
    p_fadd.add_argument("--title", default="")
    p_fadd.add_argument("--folder", default="pinned")
    p_fadd.add_argument("--tag", action="append", default=[])
    p_fls = fsub.add_parser("list", help="list or search favorites")
    p_fls.add_argument("query", nargs="?", default="")
    p_fls.add_argument("--all-bookmarks", action="store_true")
    p_fls.add_argument("--json", action="store_true")

    p_rol = sub.add_parser("rolodex", help="manage cross-device contacts rolodex")
    rsub = p_rol.add_subparsers(dest="rolodex_cmd")
    p_radd = rsub.add_parser("add", help="add or update a contact")
    p_radd.add_argument("name")
    p_radd.add_argument("--email", action="append", default=[])
    p_radd.add_argument("--phone", action="append", default=[])
    p_radd.add_argument("--org", default="")
    p_radd.add_argument("--role", default="")
    p_radd.add_argument("--website", default="")
    p_radd.add_argument("--handle", action="append", default=[], metavar="KIND=VALUE")
    p_radd.add_argument("--tag", action="append", default=[])
    p_radd.add_argument("--note", default="")
    p_rimp = rsub.add_parser("import-vcf", help="import contacts from a vCard (.vcf) export")
    p_rimp.add_argument("file")
    p_rimp.add_argument("--dry-run", action="store_true")
    p_rfind = rsub.add_parser("find", help="search rolodex contacts")
    p_rfind.add_argument("query", nargs="?", default="")
    p_rfind.add_argument("--json", action="store_true")

    p_note = sub.add_parser("note", help="manage cross-device pinned notes and vault manifests")
    nsub = p_note.add_subparsers(dest="note_cmd")
    p_npin = nsub.add_parser("pin", help="pin a quick cross-device note")
    p_npin.add_argument("title")
    p_npin.add_argument("body")
    p_npin.add_argument("--tag", action="append", default=[])
    p_nls = nsub.add_parser("list", help="list or search pinned notes and vaults")
    p_nls.add_argument("query", nargs="?", default="")
    p_nls.add_argument("--json", action="store_true")

    p_files = sub.add_parser("files", help="manage cross-device synced folder roots")
    flsub = p_files.add_subparsers(dest="files_cmd")
    p_fladd = flsub.add_parser("add", help="declare a cross-device synced folder root")
    p_fladd.add_argument("name")
    p_fladd.add_argument("--path", required=True)
    p_fladd.add_argument("--provider", default="aithersync",
                         choices=["aithersync", "proton-drive", "awshare"])
    p_fladd.add_argument("--remote", default="")
    p_flls = flsub.add_parser("list", help="list declared synced folder roots")
    p_flls.add_argument("--json", action="store_true")

    p_sync = sub.add_parser("sync", help="push or pull all 6 personal-hub domains")
    p_sync.add_argument("--push", action="store_true", help="push local personal domains")
    p_sync.add_argument("--pull", action="store_true", help="pull remote personal domains")
    p_sync.add_argument("--capture", action="store_true", help="run local capture before pushing")
    p_sync.add_argument("--dry-run", action="store_true")


def _status_snapshot() -> dict[str, Any]:
    browser = read_json(browser_settings_path())
    rolodex = read_json(rolodex_path())
    proton = read_json(proton_config_path())
    notes = read_json(notes_manifest_path())
    files = read_json(files_manifest_path())
    vault = read_json(vault_manifest_path())
    return {
        "browser": {
            "path": str(browser_settings_path()),
            "present": browser_settings_path().is_file(),
            "favorites": len(browser.get("favorites") or {}) if isinstance(browser.get("favorites"), dict) else 0,
            "bookmarks": len(browser.get("bookmarks") or {}) if isinstance(browser.get("bookmarks"), dict) else 0,
            "extensions": len(browser.get("extensions") or []) if isinstance(browser.get("extensions"), list) else 0,
        },
        "rolodex": {
            "path": str(rolodex_path()),
            "present": rolodex_path().is_file(),
            "contacts": len(rolodex.get("contacts") or {}) if isinstance(rolodex.get("contacts"), dict) else 0,
        },
        "proton": {
            "path": str(proton_config_path()),
            "present": proton_config_path().is_file(),
            "apps": sorted(k for k, v in (proton.get("apps") or {}).items() if v) if isinstance(proton.get("apps"), dict) else [],
        },
        "notes": {
            "path": str(notes_manifest_path()),
            "present": notes_manifest_path().is_file(),
            "vaults": len(notes.get("vaults") or {}) if isinstance(notes.get("vaults"), dict) else 0,
            "pinned_notes": len(notes.get("pinned_notes") or {}) if isinstance(notes.get("pinned_notes"), dict) else 0,
        },
        "files": {
            "path": str(files_manifest_path()),
            "present": files_manifest_path().is_file(),
            "sync_roots": len(files.get("sync_roots") or {}) if isinstance(files.get("sync_roots"), dict) else 0,
        },
        "vault": {
            "path": str(vault_manifest_path()),
            "present": vault_manifest_path().is_file(),
            "provider": vault.get("provider", ""),
            "sources": list(vault.get("sources") or []) if isinstance(vault.get("sources"), list) else [],
        },
    }


def cmd_personal(args: argparse.Namespace) -> int:
    sub = getattr(args, "personal_cmd", None) or "status"

    if sub == "status":
        snap = _status_snapshot()
        if getattr(args, "json", False):
            print(json.dumps(snap, indent=2))
            return 0
        print(f"browser : {snap['browser']['favorites']} favorites, {snap['browser']['bookmarks']} bookmarks, {snap['browser']['extensions']} extensions ({snap['browser']['path']})")
        print(f"rolodex : {snap['rolodex']['contacts']} contacts ({snap['rolodex']['path']})")
        print(f"proton  : {', '.join(snap['proton']['apps']) or 'none detected'} ({snap['proton']['path']})")
        print(f"notes   : {snap['notes']['vaults']} vaults, {snap['notes']['pinned_notes']} pinned notes ({snap['notes']['path']})")
        print(f"files   : {snap['files']['sync_roots']} sync roots ({snap['files']['path']})")
        print(f"vault   : {snap['vault']['provider'] or 'unconfigured'} sources={snap['vault']['sources']} ({snap['vault']['path']})")
        return 0

    if sub == "capture":
        specific = any([getattr(args, "browsers", False), getattr(args, "proton", False), getattr(args, "notes", False)])
        results: dict[str, Any] = {}
        dry = bool(getattr(args, "dry_run", False))
        if not specific or getattr(args, "browsers", False):
            results["browser"] = capture_browsers(dry_run=dry)
        if not specific or getattr(args, "proton", False):
            results["proton"] = capture_proton(dry_run=dry)
        if not specific or getattr(args, "notes", False):
            results["notes"] = capture_notes(dry_run=dry)
        if getattr(args, "json", False):
            print(json.dumps(results, indent=2))
            return 0
        for name, res in results.items():
            if name == "browser":
                print(
                    f"browser : detected={res['detected_browsers'] or ['none']} "
                    f"bookmarks={res['bookmarks_total']} (+{res['bookmarks_added']}) "
                    f"favorites={res['favorites_total']} (+{res['favorites_added']}) "
                    f"extensions={res['extensions_total']}"
                )
            elif name == "proton":
                print(f"proton  : detected={res['detected_apps'] or ['none']}")
            elif name == "notes":
                print(f"notes   : detected_vaults={res['detected_vaults'] or ['none']} total={res['vaults_total']}")
        return 0

    if sub == "fav":
        fcmd = getattr(args, "fav_cmd", None) or "list"
        if fcmd == "add":
            try:
                fid, rec = add_favorite(args.url, title=args.title, folder=args.folder, tags=args.tag)
            except ValueError as exc:
                print(f"REFUSED: {exc}")
                return 1
            print(f"saved favorite {fid}: {rec['title']} -> {rec['url']}")
            return 0
        data = read_json(browser_settings_path())
        pool = dict(data.get("favorites") or {}) if isinstance(data.get("favorites"), dict) else {}
        if getattr(args, "all_bookmarks", False) and isinstance(data.get("bookmarks"), dict):
            for bid, brec in data["bookmarks"].items():
                pool.setdefault(bid, brec)
        q = (getattr(args, "query", "") or "").strip().lower()
        hits = []
        for fid, rec in sorted(pool.items(), key=lambda kv: str((kv[1] or {}).get("title", "")).lower()):
            if not isinstance(rec, dict):
                continue
            if not q or q in f"{rec.get('title', '')} {rec.get('url', '')} {rec.get('folder', '')}".lower():
                hits.append((fid, rec))
        if getattr(args, "json", False):
            print(json.dumps(dict(hits), indent=2))
            return 0
        for fid, rec in hits:
            print(f"  {rec.get('title', '?')}  [{rec.get('folder', '')}]  {rec.get('url', '')}")
        print(f"{len(hits)} item(s)")
        return 0

    if sub == "rolodex":
        rcmd = getattr(args, "rolodex_cmd", None) or "find"
        if rcmd == "add":
            handles: dict[str, str] = {}
            for raw_h in args.handle:
                if "=" in raw_h:
                    k, v = raw_h.split("=", 1)
                    handles[k] = v
            cid, rec = upsert_contact(
                args.name,
                emails=args.email,
                phones=args.phone,
                org=args.org,
                role=args.role,
                website=args.website,
                handles=handles,
                tags=args.tag,
                note=args.note,
            )
            print(f"saved contact {cid}: {rec['display_name']}")
            return 0
        if rcmd == "import-vcf":
            p = Path(args.file).expanduser()
            if not p.is_file():
                print(f"DEAD: vCard file not found: {p}")
                return 2
            res = import_vcard_file(p, dry_run=bool(args.dry_run))
            print(f"imported {res['imported']} contact(s) (total {res['total']}) into {res['path']}")
            return 0
        hits = search_rolodex(getattr(args, "query", ""))
        if getattr(args, "json", False):
            print(json.dumps(dict(hits), indent=2))
            return 0
        for _cid, rec in hits:
            emails = ", ".join(rec.get("emails") or [])
            phones = ", ".join(rec.get("phones") or [])
            org = f" ({rec['org']})" if rec.get("org") else ""
            print(f"  {rec.get('display_name', '?')}{org}  {emails}  {phones}".rstrip())
        print(f"{len(hits)} contact(s)")
        return 0

    if sub == "note":
        ncmd = getattr(args, "note_cmd", None) or "list"
        if ncmd == "pin":
            nid, rec = pin_note(args.title, args.body, tags=args.tag)
            print(f"pinned note {nid}: {rec['title']}")
            return 0
        data = read_json(notes_manifest_path())
        if getattr(args, "json", False):
            print(json.dumps({"vaults": data.get("vaults") or {}, "pinned_notes": data.get("pinned_notes") or {}}, indent=2))
            return 0
        vaults = data.get("vaults") if isinstance(data.get("vaults"), dict) else {}
        for slug, vrec in sorted(vaults.items()):
            print(f"  vault/{slug}: {vrec.get('name', slug)} ({vrec.get('kind', '?')})")
        pinned = data.get("pinned_notes") if isinstance(data.get("pinned_notes"), dict) else {}
        q = (getattr(args, "query", "") or "").strip().lower()
        for nid, nrec in sorted(pinned.items()):
            if not isinstance(nrec, dict):
                continue
            if not q or q in f"{nrec.get('title', '')} {nrec.get('body', '')}".lower():
                print(f"  pin/{nid}: {nrec.get('title', '?')} -- {nrec.get('body', '')[:80]}")
        return 0

    if sub == "files":
        flcmd = getattr(args, "files_cmd", None) or "list"
        if flcmd == "add":
            slug, rec = add_sync_root(args.name, args.path, provider=args.provider, remote_prefix=args.remote)
            print(f"registered sync root {slug}: {rec['provider']} -> {rec['remote_prefix']}")
            return 0
        data = read_json(files_manifest_path())
        roots_map = data.get("sync_roots") if isinstance(data.get("sync_roots"), dict) else {}
        if getattr(args, "json", False):
            print(json.dumps(roots_map, indent=2))
            return 0
        for slug, rec in sorted(roots_map.items()):
            print(f"  {slug}: {rec.get('provider', '?')} -> {rec.get('remote_prefix', '')}")
        print(f"{len(roots_map)} sync root(s)")
        return 0

    if sub == "sync":
        from . import cli as _cli

        do_push = bool(getattr(args, "push", False))
        do_pull = bool(getattr(args, "pull", False))
        if not do_push and not do_pull:
            do_pull = True
            do_push = True
        if do_push and getattr(args, "capture", False):
            capture_browsers(dry_run=bool(args.dry_run))
            capture_proton(dry_run=bool(args.dry_run))
            capture_notes(dry_run=bool(args.dry_run))
        rc = 0
        for dom_name in PERSONAL_DOMAINS:
            dom = get_domain(dom_name)
            if do_pull:
                sub_args = argparse.Namespace(**vars(args))
                sub_args.domain = dom_name
                sub_args.all_domains = False
                if not getattr(args, "quiet", False):
                    print(f"[pull:{dom_name}]")
                rc = max(rc, _cli.cmd_pull(sub_args))
            if do_push and dom.locate(None).is_file():
                sub_args = argparse.Namespace(**vars(args))
                sub_args.domain = dom_name
                sub_args.all_domains = False
                if not getattr(args, "quiet", False):
                    print(f"[push:{dom_name}]")
                rc = max(rc, _cli.cmd_push(sub_args))
        return rc

    return 1


# ------------------------------------------------------------------ self-test


_CRED_FILTER_TERMS = frozenset({"apikey", "key", "secret", "password", "token", "auth", "credentials"})


def self_test() -> list[str]:
    """Pure offline checks for all 6 personal-hub domains and capture parsers."""
    problems: list[str] = []

    # 1. Domain hygiene: unique namespaces, strict_inbound, no credential-named synced keys.
    for name in PERSONAL_DOMAINS:
        dom = get_domain(name)
        if not dom.strict_inbound:
            problems.append(f"{name}: strict_inbound must be True")
        for sk in dom.synced_keys:
            terms = sk.replace("-", "_").lower().split("_")
            if any(t in _CRED_FILTER_TERMS for t in terms):
                problems.append(f"{name}: synced key {sk!r} would be dropped by server credential filter")

    # 2. Secrets never leave or arrive on any personal domain.
    browser_dom = get_domain("browser")
    b_sent = redact(
        {
            "version": 1,
            "favorites": {"f1": {"title": "Docs", "url": "https://example.com"}},
            "cookies": [{"name": "sid", "value": "secret"}],
            "passwords": [{"u": "a", "p": "b"}],
            "preferences": {"homepage": "https://example.com", "profile_path": "/local/p"},
        },
        domain=browser_dom,
    )
    if "cookies" in b_sent or "passwords" in b_sent or "profile_path" in b_sent.get("preferences", {}):
        problems.append("browser domain leaked cookies, passwords, or profile_path")

    vault_dom = get_domain("vault")
    v_merged = merge(
        {"version": 1, "provider": "hybrid-lockbox", "sources": ["proton-pass"]},
        {"password": "nope", "username": "nope", "totp_uri": "otpauth://nope", "sources": ["edge"]},
        domain=vault_dom,
    )
    if any(k in v_merged for k in ("password", "username", "totp_uri")):
        problems.append("vault domain accepted secret key on inbound merge")
    if sorted(v_merged.get("sources") or []) != ["edge", "proton-pass"]:
        problems.append("vault domain did not union sources")

    # 3. End-to-end synthetic capture: Chromium bookmarks + userinfo strip + Obsidian + vCard.
    with tempfile.TemporaryDirectory(prefix="awsettings-personal-test-") as td:
        root = Path(td)
        local_app = root / "Local"
        roaming_app = root / "Roaming"
        edge_def = local_app / "Microsoft" / "Edge" / "User Data" / "Default"
        edge_def.mkdir(parents=True)
        (edge_def / "Bookmarks").write_text(
            json.dumps({
                "roots": {
                    "bookmark_bar": {
                        "children": [
                            {"type": "url", "name": "Portal", "url": "https://alice:hunter2@example.com/app"},
                            {"type": "url", "name": "UnsafeJS", "url": "javascript:alert(1)"},
                        ]
                    }
                }
            }),
            encoding="utf-8",
        )
        (local_app / "Proton Pass").mkdir(parents=True)
        obs_dir = roaming_app / "obsidian"
        obs_dir.mkdir(parents=True)
        (obs_dir / "obsidian.json").write_text(
            json.dumps({"vaults": {"v1": {"path": "/secret/local/MyNotes", "ts": 1}}}),
            encoding="utf-8",
        )

        fake_roots = {"local": [local_app], "roaming": [roaming_app], "config": []}
        b_out = root / "browser.json"
        b_res = capture_browsers(target=b_out, roots=fake_roots)
        if b_res["bookmarks_total"] != 1:
            problems.append(f"browser capture expected 1 safe bookmark, got {b_res['bookmarks_total']}")
        b_data = read_json(b_out)
        if "hunter2" in json.dumps(b_data):
            problems.append("browser capture leaked URL userinfo credentials")

        p_out = root / "proton.json"
        v_out = root / "vault.json"
        p_res = capture_proton(target=p_out, vault_target=v_out, roots=fake_roots)
        if "proton_pass" not in p_res["detected_apps"]:
            problems.append("proton capture failed to detect Proton Pass")

        n_out = root / "notes.json"
        capture_notes(target=n_out, roots=fake_roots)
        n_sent = redact(read_json(n_out), domain=get_domain("notes"))
        if "local_paths" in n_sent or "/secret/local/MyNotes" in json.dumps(n_sent):
            problems.append("notes domain leaked local_paths on redact")
        if "mynotes" not in (n_sent.get("vaults") or {}):
            problems.append("notes capture did not record obsidian vault slug")

        vcf = root / "contacts.vcf"
        vcf.write_text(
            "BEGIN:VCARD\nVERSION:3.0\nFN:Ada Lovelace\nEMAIL:ada@example.com\n"
            "TEL:+1-555-0100\nORG:Analytical Engine\nCATEGORIES:VIP,Engineer\nEND:VCARD\n",
            encoding="utf-8",
        )
        r_out = root / "rolodex.json"
        r_res = import_vcard_file(vcf, target=r_out)
        if r_res["imported"] != 1:
            problems.append("rolodex vCard import did not import 1 contact")

    return problems
