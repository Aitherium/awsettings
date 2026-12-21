"""Tests for the native ``proton`` settings domain, validators, status, doctor, and CLI."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from awsettings import cli, doctor_local, proton
from awsettings.core import merge, redact
from awsettings.domains import get_domain

FIXED_NOW = 1797608400.0  # 2026-12-18T15:40:00Z


def _make_mock_env(
    *,
    pass_cli_present: bool = True,
    pass_cli_auth: bool = True,
    pass_cli_err: str = "not logged in",
    pats: list[dict] | None = None,
    drive_present: bool = True,
    pass_present: bool = True,
    cred_store_env: str = "pass",
):
    bins = {
        "pass-cli": "/usr/local/bin/pass-cli" if pass_cli_present else None,
        "proton-drive": "/usr/local/bin/proton-drive" if drive_present else None,
        "pass": "/usr/bin/pass" if pass_present else None,
    }

    def fake_which(name: str) -> str | None:
        return bins.get(name)

    default_pats = [
        {
            "pat_id": "opaque_secret_pat_id_should_never_be_printed",
            "name": "aither-secrets-mirror",
            "expire_time": int(FIXED_NOW + 90 * 86400),
        }
    ]
    pat_list = default_pats if pats is None else pats

    def fake_runner(cmd: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        _ = timeout
        if cmd == ["pass-cli", "--version"]:
            return (0, "Proton Pass CLI 2.8.2 (281af0b)\n", "")
        if cmd == ["pass-cli", "info", "--output", "json"]:
            if not pass_cli_auth:
                return (1, "", pass_cli_err)
            return (
                0,
                json.dumps({
                    "release_track": "stable",
                    "id": "opaque_user_id_do_not_expose",
                    "username": "wzns",
                    "email": "david@aitherium.com",
                    "session_has_lock": False,
                }),
                "",
            )
        if cmd == ["pass-cli", "agent", "list", "--output", "json"]:
            return (0, json.dumps(pat_list), "")
        if cmd == ["proton-drive", "version"]:
            return (
                0,
                "Proton Drive CLI cli-drive@0.9.0+75612299\n"
                "Proton Drive SDK js@0.22.2+75612299\n",
                "",
            )
        if cmd == ["pass", "--version"]:
            return (
                0,
                "============================================\n"
                "= pass: the standard unix password manager =\n"
                "=                  v1.7.4                  =\n",
                "",
            )
        return (127, "", f"unexpected cmd: {cmd}")

    env = {"PROTON_DRIVE_CREDENTIALS_STORE": cred_store_env} if cred_store_env else {}
    return fake_which, fake_runner, env


# ------------------------------------------------------------------ schema & defaults


def test_proton_schema_defaults(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))

    eff, meta = proton.load_proton_settings()
    assert meta["present"] is False
    assert meta["sod_ok"] is True
    assert meta["config_errors"] == []
    assert eff == {
        "mirror_vault": "AitherSecrets-Mirror",
        "breakglass_vault": "Aither-Breakglass",
        "escrow_dir": "/my-files/AitherEscrow",
        "drive_credentials_store": "pass",
        "pat_rotation_days": 90,
        "rke004_enabled": False,
        "sk004_enabled": False,
        "lumo_enabled": False,
        "lumo_default_model": "lumo-max",
        "lumo_base_url": "https://lumo-api.proton.me/v1",
    }


def test_proton_set_get_persist_preserves_personal_keys(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))
    cfg.write_text(
        json.dumps(
            {"version": 1, "apps": {"proton_pass": True}, "drive": {"provider": "proton-drive"}}
        ),
        encoding="utf-8",
    )

    res = proton.set_proton_setting("proton.pat_rotation_days", 180)
    assert res["key"] == "proton.pat_rotation_days"
    assert res["value"] == 180

    proton.set_proton_setting("rke004_enabled", True)
    proton.set_proton_setting("sk004_enabled", "true")
    proton.set_proton_setting("lumo_enabled", True)
    proton.set_proton_setting("lumo_default_model", "lumo-lite")
    proton.set_proton_setting("drive_credentials_store", "keychain")
    proton.set_proton_setting("escrow_dir", "/my-files/CustomEscrow/")
    proton.set_proton_setting("lumo_base_url", "https://lumo-api.proton.me/v1/")

    val, _ = proton.get_proton_setting("pat_rotation_days")
    assert val == 180
    assert proton.get_proton_setting("proton.rke004_enabled")[0] is True
    assert proton.get_proton_setting("sk004_enabled")[0] is True
    assert proton.get_proton_setting("lumo_default_model")[0] == "lumo-lite"
    assert proton.get_proton_setting("drive_credentials_store")[0] == "keychain"
    assert proton.get_proton_setting("escrow_dir")[0] == "/my-files/CustomEscrow"
    assert proton.get_proton_setting("lumo_base_url")[0] == "https://lumo-api.proton.me/v1"

    on_disk = json.loads(cfg.read_text(encoding="utf-8"))
    assert on_disk["apps"] == {"proton_pass": True}
    assert on_disk["drive"] == {"provider": "proton-drive"}
    assert on_disk["pat_rotation_days"] == 180


def test_proton_domain_sync_redacts_secrets_and_keeps_credentials_store_home():
    dom = get_domain("proton")
    assert dom.name == "proton"
    assert dom.namespace == "awproton"
    assert dom.strict_inbound is True

    local = {
        "version": 1,
        "mirror_vault": "AitherSecrets-Mirror",
        "breakglass_vault": "Aither-Breakglass",
        "escrow_dir": "/my-files/AitherEscrow",
        "drive_credentials_store": "pass",
        "pat_rotation_days": 90,
        "rke004_enabled": True,
        "sk004_enabled": False,
        "lumo_enabled": False,
        "lumo_default_model": "lumo-max",
        "lumo_base_url": "https://lumo-api.proton.me/v1",
        "pat_token": "pst_never_sync",
        "lumo_api_key": "sk-never-sync",
    }
    sent = redact(local, domain=dom)
    assert sent["mirror_vault"] == "AitherSecrets-Mirror"
    assert sent["pat_rotation_days"] == 90
    assert sent["rke004_enabled"] is True
    assert "drive_credentials_store" not in sent
    assert "pat_token" not in sent
    assert "lumo_api_key" not in sent

    merged = merge(
        local,
        {
            "pat_rotation_days": 60,
            "drive_credentials_store": "keychain",
            "agent_token": "pst_planted",
            "unknown_key": 123,
        },
        domain=dom,
    )
    assert merged["pat_rotation_days"] == 60
    assert merged["drive_credentials_store"] == "pass"
    assert "agent_token" not in merged
    assert "unknown_key" not in merged


# ------------------------------------------------------------------ hard validators


def test_proton_sod_refuses_identical_mirror_and_breakglass_vaults(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))

    with pytest.raises(ValueError, match="separation of duties"):
        proton.set_proton_setting("mirror_vault", "Aither-Breakglass")

    with pytest.raises(ValueError, match="separation of duties"):
        proton.set_proton_setting("mirror_vault", "  aither-breakglass  ")

    with pytest.raises(ValueError, match="separation of duties"):
        proton.set_proton_setting("breakglass_vault", "AitherSecrets-Mirror")

    with pytest.raises(ValueError, match="separation of duties"):
        proton.ensure_proton_defaults(
            overrides={"mirror_vault": "SharedVault", "breakglass_vault": "sharedvault"}
        )

    assert not cfg.exists()


@pytest.mark.parametrize(
    "bad_days", [0, -1, -90, 366, 367, 1000, True, False, 90.5, "90.5", "ninety"]
)
def test_proton_pat_rotation_days_refuses_out_of_bounds(bad_days, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))
    with pytest.raises(ValueError):
        proton.set_proton_setting("pat_rotation_days", bad_days)


@pytest.mark.parametrize("good_days", [1, 30, 90, 365, "1", "365"])
def test_proton_pat_rotation_days_accepts_valid_bounds(good_days, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))
    res = proton.set_proton_setting("pat_rotation_days", good_days)
    assert res["value"] == int(good_days)


@pytest.mark.parametrize(
    "secret_val",
    [
        "pst_live_0123456789abcdef",
        "vault-pst_leaked",
        "sk-ant-" + "api03-secretvalue12345",
        "sk-proj-secret1234",
        "ghp_" + "abcdefghijklmnopqrstuvwxyz123456",
        "hf_" + "abcdefghijklmnopqrstuvwxyz123456",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
    ],
)
def test_proton_refuses_secret_shaped_strings_without_echoing_secret(
    secret_val: str, tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))
    for key in ("mirror_vault", "breakglass_vault", "escrow_dir", "lumo_base_url"):
        val = f"/{secret_val}" if key == "escrow_dir" else (
            f"https://lumo-api.proton.me/{secret_val}" if key == "lumo_base_url" else secret_val
        )
        with pytest.raises(ValueError) as exc_info:
            proton.set_proton_setting(key, val)
        assert "secret-shaped" in str(exc_info.value)
        assert secret_val not in str(exc_info.value)


def test_proton_enum_url_and_path_validation(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))

    with pytest.raises(ValueError):
        proton.set_proton_setting("drive_credentials_store", "plaintext")
    with pytest.raises(ValueError):
        proton.set_proton_setting("lumo_default_model", "gpt-4o")
    with pytest.raises(ValueError):
        proton.set_proton_setting("lumo_base_url", "ftp://lumo-api.proton.me/v1")
    with pytest.raises(ValueError):
        proton.set_proton_setting("lumo_base_url", "https://user:pass@lumo-api.proton.me/v1")
    with pytest.raises(ValueError):
        proton.set_proton_setting("escrow_dir", "relative/path")
    with pytest.raises(ValueError):
        proton.set_proton_setting("escrow_dir", "/my-files/../escape")


# ------------------------------------------------------------------ status & doctor


def test_proton_status_and_doctor_healthy(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))
    fake_which, fake_runner, env = _make_mock_env()

    st = proton.proton_status(runner=fake_runner, which=fake_which, env=env, now=FIXED_NOW)
    assert st["vault_separation"]["ok"] is True
    assert st["pass_cli"]["installed"] is True
    assert st["pass_cli"]["version"] == "2.8.2"
    assert st["pass_cli"]["authenticated"] is True
    assert st["pass_cli"]["email"] == "david@aitherium.com"
    assert st["pats"]["count"] == 1
    assert st["pats"]["nearest_pat_name"] == "aither-secrets-mirror"
    assert st["pats"]["nearest_expiry_days"] == 90.0
    assert st["pats"]["expiring_soon"] is False
    assert st["pats"]["expired"] is False
    assert st["proton_drive"]["installed"] is True
    assert st["proton_drive"]["version"] == "0.9.0"
    assert st["credentials_store"]["pass_installed"] is True
    assert st["credentials_store"]["pass_version"] == "1.7.4"
    assert st["credentials_store"]["env_matches"] is True
    # Must never expose opaque IDs or secret tokens
    serialized = json.dumps(st)
    assert "opaque_secret_pat_id" not in serialized
    assert "opaque_user_id" not in serialized

    rep = proton.proton_doctor(runner=fake_runner, which=fake_which, env=env, now=FIXED_NOW)
    assert rep["ok"] is True
    assert rep["status"] == "ok"
    assert rep["exit_code"] == 0
    assert rep["errors"] == []
    assert rep["warnings"] == []


def test_proton_doctor_warns_on_expiring_pat_within_14_days_and_fails_on_expired(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))

    # 7 days remaining -> WARN (<= 14d)
    expiring_pats = [
        {
            "pat_id": "id1",
            "name": "aither-secrets-mirror",
            "expire_time": int(FIXED_NOW + 7 * 86400),
        }
    ]
    fake_which, fake_runner, env = _make_mock_env(pats=expiring_pats)
    rep = proton.proton_doctor(runner=fake_runner, which=fake_which, env=env, now=FIXED_NOW)
    assert rep["ok"] is True
    assert rep["status"] == "warn"
    assert rep["exit_code"] == 0
    assert any("expires in 7.0d" in w for w in rep["warnings"])
    pat_chk = next(c for c in rep["checks"] if c["name"] == "pat_expiry")
    assert pat_chk["status"] == "warn"

    # Expired (-2 days) -> FAIL
    expired_pats = [
        {
            "pat_id": "id2",
            "name": "aither-secrets-mirror",
            "expire_time": int(FIXED_NOW - 2 * 86400),
        }
    ]
    fake_which2, fake_runner2, env2 = _make_mock_env(pats=expired_pats)
    rep2 = proton.proton_doctor(runner=fake_runner2, which=fake_which2, env=env2, now=FIXED_NOW)
    assert rep2["ok"] is False
    assert rep2["status"] == "fail"
    assert rep2["exit_code"] == 1
    assert any("EXPIRED" in e for e in rep2["errors"])


def test_proton_doctor_fails_on_missing_binaries(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))
    fake_which, fake_runner, env = _make_mock_env(
        pass_cli_present=False, drive_present=False, pass_present=False
    )

    rep = proton.proton_doctor(runner=fake_runner, which=fake_which, env=env, now=FIXED_NOW)
    assert rep["ok"] is False
    assert rep["status"] == "fail"
    assert rep["exit_code"] == 1
    by_name = {c["name"]: c["status"] for c in rep["checks"]}
    assert by_name["pass_cli"] == "fail"
    assert by_name["proton_drive"] == "fail"
    assert by_name["credentials_store"] == "fail"


def test_proton_doctor_fails_when_unauthenticated_and_redacts_secret_stderr(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(tmp_path / "proton.json"))
    fake_which, fake_runner, env = _make_mock_env(
        pass_cli_auth=False,
        pass_cli_err="auth failed for pst_leaked_token_9999",
    )

    rep = proton.proton_doctor(runner=fake_runner, which=fake_which, env=env, now=FIXED_NOW)
    assert rep["ok"] is False
    assert rep["status"] == "fail"
    assert rep["exit_code"] == 1
    assert "pst_leaked_token_9999" not in json.dumps(rep)
    auth_chk = next(c for c in rep["checks"] if c["name"] == "pass_cli_auth")
    assert auth_chk["status"] == "fail"


def test_proton_doctor_catches_hand_edited_sod_and_secret_on_disk(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))
    leaked_tok = "ghp_" + "secretleakedondisk12345"
    cfg.write_text(
        json.dumps({
            "version": 1,
            "mirror_vault": "Aither-Breakglass",
            "breakglass_vault": "Aither-Breakglass",
            "rogue_key": leaked_tok,
        }),
        encoding="utf-8",
    )
    fake_which, fake_runner, env = _make_mock_env()
    rep = proton.proton_doctor(runner=fake_runner, which=fake_which, env=env, now=FIXED_NOW)
    assert rep["ok"] is False
    assert rep["exit_code"] == 1
    assert leaked_tok not in json.dumps(rep)
    by_name = {c["name"]: c["status"] for c in rep["checks"]}
    assert by_name["vault_separation"] == "fail"
    assert by_name["config"] == "fail"


# ------------------------------------------------------------------ CLI & doctor_local


def test_cli_proton_get_set_list_and_refusals(tmp_path: Path, monkeypatch, capsys):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))

    assert cli.main(["get", "proton.mirror_vault"]) == 0
    assert json.loads(capsys.readouterr().out) == "AitherSecrets-Mirror"

    assert cli.main(["set", "proton.pat_rotation_days", "60"]) == 0
    capsys.readouterr()
    assert cli.main(["--domain", "proton", "get", "pat_rotation_days"]) == 0
    assert json.loads(capsys.readouterr().out) == 60

    assert cli.main(["--domain", "proton", "list", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    vals = {row["key"]: row["value"] for row in listed["entries"]}
    assert vals["proton.pat_rotation_days"] == 60
    assert vals["proton.breakglass_vault"] == "Aither-Breakglass"

    # Refusals exit 1
    assert cli.main(["set", "proton.mirror_vault", "Aither-Breakglass"]) == 1
    assert "REFUSED" in capsys.readouterr().out
    assert cli.main(["set", "proton.pat_rotation_days", "400"]) == 1
    assert "REFUSED" in capsys.readouterr().out
    assert cli.main(["set", "proton.mirror_vault", "pst_should_fail"]) == 1
    out = capsys.readouterr().out
    assert "REFUSED" in out
    assert "pst_should_fail" not in out


def test_cli_proton_status_and_doctor_commands(tmp_path: Path, monkeypatch, capsys):
    cfg = tmp_path / "proton.json"
    monkeypatch.setenv("AWSETTINGS_PROTON_FILE", str(cfg))
    fake_which, fake_runner, env = _make_mock_env()
    monkeypatch.setattr(proton.shutil, "which", fake_which)
    monkeypatch.setattr(proton, "_default_runner", fake_runner)
    monkeypatch.setenv("PROTON_DRIVE_CREDENTIALS_STORE", env["PROTON_DRIVE_CREDENTIALS_STORE"])
    monkeypatch.setattr(proton.time, "time", lambda: FIXED_NOW)

    assert cli.main(["proton", "status", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["pass_cli"]["email"] == "david@aitherium.com"
    assert st["pass_cli"]["version"] == "2.8.2"
    assert st["proton_drive"]["version"] == "0.9.0"
    assert st["credentials_store"]["pass_version"] == "1.7.4"

    assert cli.main(["proton", "doctor"]) == 0
    doc_out = capsys.readouterr().out
    assert "david@aitherium.com" in doc_out
    assert "2.8.2" in doc_out
    assert "0.9.0" in doc_out
    assert "1.7.4" in doc_out
    assert "verdict: ok" in doc_out

    assert cli.main(["proton", "doctor", "--json"]) == 0
    doc_json = json.loads(capsys.readouterr().out)
    assert doc_json["ok"] is True
    assert doc_json["exit_code"] == 0

    # Doctor local hook surfaces Proton cleanly inside `awsettings doctor`
    lines = doctor_local._doctor_local()
    assert any("david@aitherium.com" in ln and "SoD ok" in ln for ln in lines)
    problems, unjudged = doctor_local._doctor_local_verdict()
    assert problems == []
    assert unjudged == []

    # Unauth fails `awsettings proton doctor` with exit 1
    fake_which_u, fake_runner_u, _ = _make_mock_env(pass_cli_auth=False)
    monkeypatch.setattr(proton.shutil, "which", fake_which_u)
    monkeypatch.setattr(proton, "_default_runner", fake_runner_u)
    assert cli.main(["proton", "doctor"]) == 1
    fail_out = capsys.readouterr().out
    assert "verdict: fail" in fail_out
