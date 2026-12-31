"""Tests verifying `awsettings antigravity` CLI wiring and validation error handling."""
from __future__ import annotations

import json

from awsettings import antigravity, cli


def test_antigravity_self_test_is_clean():
    assert antigravity.self_test() == []


def test_antigravity_cli_show_set_check_and_validation(tmp_path, monkeypatch, capsys):
    mode_file = tmp_path / "antigravity-mode.json"
    wsl_state = tmp_path / "wsl_state.json"
    monkeypatch.setenv("AWSETTINGS_ANTIGRAVITY_MODE_FILE", str(mode_file))
    monkeypatch.setenv("AWSETTINGS_ANTIGRAVITY_WSL_STATE", str(wsl_state))
    monkeypatch.setenv("AWSETTINGS_NO_WSL_WINREG", "1")

    # Show default mode via top-level `awsettings antigravity show --json`.
    rc = cli.main(["antigravity", "show", "--json"])
    assert rc == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["source"] == "default"
    assert shown["intent"]["runtime"] == "awnix"

    # Set intent without applying to real process env (--no-apply).
    rc = cli.main(
        [
            "antigravity",
            "set",
            "--runtime",
            "windows",
            "--provider",
            "fusion",
            "--no-apply",
            "--json",
        ]
    )
    assert rc == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["ok"] is True
    assert saved["applied"] is False
    assert saved["intent"]["runtime"] == "windows"
    assert saved["intent"]["provider"] == "fusion"

    # Invalid port exits 2 cleanly (no unhandled traceback).
    rc = cli.main(["antigravity", "set", "--ls-port", "80", "--no-apply", "--json"])
    assert rc == 2
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False and "ls_port" in err["error"]
