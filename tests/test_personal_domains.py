"""Tests for the personal-hub awsettings domains and capture/CLI engine:
browser, rolodex, proton, notes, files, and vault pointer manifest.
"""
from __future__ import annotations

import json
import sqlite3

from awsettings import cli, personal
from awsettings.core import merge, redact
from awsettings.domains import all_domains, get_domain

CREDENTIAL_TERMS = {"apikey", "key", "secret", "password", "token", "auth", "credentials"}


def test_all_personal_domains_registered_with_unique_namespaces_and_safe_keys():
    domains = all_domains()
    namespaces: dict[str, str] = {}
    for name, dom in domains.items():
        assert dom.namespace not in namespaces, (
            f"namespace collision: {name} and {namespaces[dom.namespace]} share {dom.namespace}"
        )
        namespaces[dom.namespace] = name

    for name in personal.PERSONAL_DOMAINS:
        assert name in domains
        dom = get_domain(name)
        assert dom.strict_inbound is True
        assert dom.deep is True
        assert dom.hookable is False
        for sk in dom.synced_keys:
            terms = sk.replace("-", "_").lower().split("_")
            assert not any(t in CREDENTIAL_TERMS for t in terms), (
                f"{name}.synced_keys contains server-filtered key {sk!r}"
            )


def test_browser_domain_strips_secrets_and_deep_merges_favorites():
    dom = get_domain("browser")
    here = {
        "version": 1,
        "default_browser": "edge",
        "favorites": {"fav_a": {"title": "Docs", "url": "https://docs.example.com"}},
        "extensions": ["edge:ext1:Reader"],
        "preferences": {"homepage": "https://start.example.com", "profile_path": "/home/me/edge"},
        "cookies": [{"name": "sid", "value": "topsecret"}],
        "passwords": [{"user": "u", "pass": "p"}],
    }
    sent = redact(here, domain=dom)
    assert "cookies" not in sent
    assert "passwords" not in sent
    assert "profile_path" not in sent["preferences"]
    assert sent["preferences"]["homepage"] == "https://start.example.com"

    there = {
        "favorites": {"fav_b": {"title": "Mail", "url": "https://mail.example.com"}},
        "extensions": ["edge:ext1:Reader", "chrome:ext2:Adblock"],
        "preferences": {"profile_path": "/other/box", "do_not_track": True},
        "sessions": {"tab": "secret-token"},
        "unknown_injected": 123,
    }
    merged = merge(here, there, domain=dom)
    assert "sessions" not in merged
    assert "unknown_injected" not in merged
    assert merged["preferences"]["profile_path"] == "/home/me/edge"
    assert merged["preferences"]["do_not_track"] is True
    assert set(merged["favorites"]) == {"fav_a", "fav_b"}
    assert merged["extensions"] == ["edge:ext1:Reader", "chrome:ext2:Adblock"]


def test_proton_and_vault_domains_never_carry_credentials():
    proton_dom = get_domain("proton")
    p_local = {
        "version": 1,
        "apps": {"proton_pass": True, "proton_mail": True},
        "drive": {"provider": "proton-drive", "local_root": "/local/ProtonDrive"},
        "mail": {"bridge_host": "127.0.0.1", "bridge_port": 1143, "folders": ["Inbox"]},
        "pass_sync": {"mode": "hybrid-lockbox", "export_path": "/tmp/export.json"},
        "bridge_password": "secret-bridge-password",
        "pgp_private_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "recovery_phrase": "twelve secret words",
    }
    p_sent = redact(p_local, domain=proton_dom)
    assert "bridge_password" not in p_sent
    assert "pgp_private_key" not in p_sent
    assert "recovery_phrase" not in p_sent
    assert "local_root" not in p_sent["drive"]
    assert "bridge_host" not in p_sent["mail"]
    assert "export_path" not in p_sent["pass_sync"]
    assert p_sent["apps"]["proton_pass"] is True

    vault_dom = get_domain("vault")
    v_local = {
        "version": 1,
        "provider": "hybrid-lockbox",
        "sources": ["proton-pass"],
        "autofill_surfaces": ["cli"],
        "password": "nope",
        "username": "nope@example.com",
        "totp_uri": "otpauth://totp/x",
    }
    v_sent = redact(v_local, domain=vault_dom)
    assert not any(k in v_sent for k in ("password", "username", "totp_uri"))
    v_merged = merge(
        v_local,
        {
            "sources": ["edge"],
            "autofill_surfaces": ["awconnect", "android"],
            "master_key": "injected",
            "export_json": "{}",
        },
        domain=vault_dom,
    )
    assert "master_key" not in v_merged
    assert "export_json" not in v_merged
    assert sorted(v_merged["sources"]) == ["edge", "proton-pass"]
    assert sorted(v_merged["autofill_surfaces"]) == ["android", "awconnect", "cli"]


def test_notes_and_files_domains_keep_local_paths_home():
    notes_dom = get_domain("notes")
    n_local = {
        "version": 1,
        "vaults": {"work": {"name": "Work", "kind": "obsidian", "enabled": True}},
        "local_paths": {"work": "/home/user/Documents/Work"},
        "strata_sync": {"enabled": True, "endpoint": "http://127.0.0.1:8123", "token_file": "/t"},
        "tags": ["arch"],
    }
    n_sent = redact(n_local, domain=notes_dom)
    assert "local_paths" not in n_sent
    assert "endpoint" not in n_sent["strata_sync"]
    assert "token_file" not in n_sent["strata_sync"]
    assert n_sent["vaults"]["work"]["name"] == "Work"

    files_dom = get_domain("files")
    f_local = {
        "version": 1,
        "sync_roots": {"docs": {"name": "Docs", "provider": "aithersync", "remote_prefix": "drive/docs"}},
        "local_mounts": {"docs": "/home/user/Docs"},
        "ignore_patterns": ["*.tmp"],
        "rclone_config": "[protondrive]\npass = secret",
    }
    f_sent = redact(f_local, domain=files_dom)
    assert "local_mounts" not in f_sent
    assert "rclone_config" not in f_sent
    assert f_sent["sync_roots"]["docs"]["provider"] == "aithersync"


def test_capture_chromium_firefox_proton_and_obsidian(tmp_path):
    local_app = tmp_path / "Local"
    roaming_app = tmp_path / "Roaming"

    # Synthetic Edge profile with Bookmark bar + nested folder + userinfo credential + JS bookmarklet
    edge_def = local_app / "Microsoft" / "Edge" / "User Data" / "Default"
    edge_def.mkdir(parents=True)
    (edge_def / "Bookmarks").write_text(
        json.dumps({
            "roots": {
                "bookmark_bar": {
                    "children": [
                        {"type": "url", "name": "Portal", "url": "https://user:pass@portal.example.com/home"},
                        {"type": "url", "name": "BadJS", "url": "javascript:void(0)"},
                        {
                            "type": "folder",
                            "name": "Dev",
                            "children": [
                                {"type": "url", "name": "Repo", "url": "https://git.example.com/org/repo"},
                            ],
                        },
                    ]
                }
            }
        }),
        encoding="utf-8",
    )
    (edge_def / "Preferences").write_text(
        json.dumps({
            "homepage": "https://u:p@start.example.com",
            "enable_do_not_track": True,
            "extensions": {
                "settings": {
                    "aaaaabbbbbccccc": {"location": 1, "manifest": {"name": "AitherConnect"}},
                    "compinternal": {"location": 5, "manifest": {"name": "InternalComponent"}},
                }
            },
        }),
        encoding="utf-8",
    )

    # Synthetic Firefox places.sqlite
    ff_prof = roaming_app / "Mozilla" / "Firefox" / "Profiles" / "abc.default"
    ff_prof.mkdir(parents=True)
    conn = sqlite3.connect(ff_prof / "places.sqlite")
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT)")
    conn.execute("CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, title TEXT)")
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://u:pw@mozilla.example.org/docs')")
    conn.execute("INSERT INTO moz_bookmarks VALUES (10, 2, NULL, 1, 'Reading')")
    conn.execute("INSERT INTO moz_bookmarks VALUES (11, 1, 1, 10, 'Mozilla Docs')")
    conn.commit()
    conn.close()

    # Synthetic Proton apps + Obsidian vault
    (local_app / "Proton Pass").mkdir(parents=True)
    (local_app / "Proton Mail").mkdir(parents=True)
    obs = roaming_app / "obsidian"
    obs.mkdir(parents=True)
    (obs / "obsidian.json").write_text(
        json.dumps({"vaults": {"abc": {"path": "/mnt/c/Users/tester/Vaults/PersonalBrain", "ts": 42}}}),
        encoding="utf-8",
    )

    roots = {"local": [local_app], "roaming": [roaming_app], "config": []}
    b_path = tmp_path / "browser.json"
    b_res = personal.capture_browsers(target=b_path, roots=roots)
    assert set(b_res["detected_browsers"]) == {"edge", "firefox"}
    assert b_res["bookmarks_total"] == 3
    assert b_res["favorites_total"] == 1
    b_raw = json.loads(b_path.read_text(encoding="utf-8"))
    assert "user:pass" not in json.dumps(b_raw)
    assert "u:pw" not in json.dumps(b_raw)
    assert "edge:aaaaabbbbbccccc:AitherConnect" in b_raw["extensions"]
    assert all("InternalComponent" not in e for e in b_raw["extensions"])
    assert b_raw["preferences"]["homepage"] == "https://start.example.com"

    p_path = tmp_path / "proton.json"
    v_path = tmp_path / "vault.json"
    p_res = personal.capture_proton(target=p_path, vault_target=v_path, roots=roots)
    assert set(p_res["detected_apps"]) == {"proton_pass", "proton_mail"}
    v_raw = json.loads(v_path.read_text(encoding="utf-8"))
    assert "proton-pass" in v_raw["sources"]

    n_path = tmp_path / "notes.json"
    n_res = personal.capture_notes(target=n_path, roots=roots)
    assert n_res["detected_vaults"] == ["personalbrain"]
    n_sent = redact(json.loads(n_path.read_text(encoding="utf-8")), domain=get_domain("notes"))
    assert "local_paths" not in n_sent
    assert n_sent["vaults"]["personalbrain"]["name"] == "PersonalBrain"


def test_vcard_import_and_cli_personal_sync_round_trip(tmp_path, monkeypatch):
    box_a = tmp_path / "box_a"
    box_b = tmp_path / "box_b"
    profile = tmp_path / "profile.json"
    box_a.mkdir()
    box_b.mkdir()

    # Machine A adds favorite, imports vCard, pins note, registers synced folder, pushes.
    monkeypatch.setenv("AITHER_HOME", str(box_a))
    monkeypatch.setenv("AWSETTINGS_PROFILE", str(profile))
    monkeypatch.delenv("AWSETTINGS_URL", raising=False)
    monkeypatch.delenv("AWSETTINGS_SIGN", raising=False)

    assert cli.main(["personal", "fav", "add", "https://alice:pw@aitherium.com", "--title", "Aitherium", "--tag", "core"]) == 0
    vcf = tmp_path / "proton-contacts.vcf"
    vcf.write_text(
        "BEGIN:VCARD\r\n"
        "VERSION:3.0\r\n"
        "FN:Grace Hopper\r\n"
        "EMAIL;TYPE=WORK:Grace.Hopper@example.com\r\n"
        "TEL;TYPE=CELL:+1-555-0199\r\n"
        "ORG:US Navy;Compilers\r\n"
        "TITLE:Rear Admiral\r\n"
        "CATEGORIES:VIP,Systems\r\n"
        "NOTE:Line one\\, still line one\\nLine\r\n"
        "  two\r\n"
        "END:VCARD\r\n",
        encoding="utf-8",
    )
    assert cli.main(["personal", "rolodex", "import-vcf", str(vcf)]) == 0
    assert cli.main(["personal", "note", "pin", "Launch Checklist", "Verify live sync", "--tag", "ops"]) == 0
    assert cli.main(["personal", "files", "add", "WorkDocs", "--path", "/local/only/WorkDocs", "--provider", "aithersync"]) == 0
    assert cli.main(["--profile", str(profile), "personal", "sync", "--push"]) == 0

    # Machine B pulls and receives everything portable, without machine A's local paths or URL passwords.
    monkeypatch.setenv("AITHER_HOME", str(box_b))
    assert cli.main(["--profile", str(profile), "personal", "sync", "--pull"]) == 0

    b_browser = json.loads((box_b / "browser.json").read_text(encoding="utf-8"))
    assert "alice:pw" not in json.dumps(b_browser)
    assert any(v["url"] == "https://aitherium.com" for v in b_browser["favorites"].values())

    b_rolodex = json.loads((box_b / "rolodex.json").read_text(encoding="utf-8"))
    assert len(b_rolodex["contacts"]) == 1
    contact = next(iter(b_rolodex["contacts"].values()))
    assert contact["display_name"] == "Grace Hopper"
    assert contact["emails"] == ["grace.hopper@example.com"]
    assert "Line one, still line one" in contact["note"]

    b_notes = json.loads((box_b / "notes.json").read_text(encoding="utf-8"))
    assert len(b_notes["pinned_notes"]) == 1

    b_files = json.loads((box_b / "files.json").read_text(encoding="utf-8"))
    assert "workdocs" in b_files["sync_roots"]
    assert "local_mounts" not in b_files
