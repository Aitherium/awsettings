"""Tests for the native ``os`` 4-tier posture domain in ``awsettings``."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from awsettings import cli, os_tier
from awsettings.core import redact
from awsettings.domains import get_domain


def test_os_domain_redacts_secrets_and_machine_local_paths() -> None:
    dom = get_domain("os")
    local = {
        "version": 1,
        "tier": "upriseos",
        "auto_escalate": True,
        "require_awseal": True,
        "b2_spend_gate": True,
        "models_root": "/srv/aither-models",
        "awzeal_url": "http://127.0.0.1:8126",
        "signing_key": "never-leaves-host",
    }
    sent = redact(local, domain=dom)
    assert sent["tier"] == "upriseos"
    assert sent["auto_escalate"] is True
    assert sent["require_awseal"] is True
    assert "models_root" not in sent
    assert "awzeal_url" not in sent
    assert "signing_key" not in sent


def test_os_tier_typed_module_and_cli_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = tmp_path / "os-tier.json"
    monkeypatch.setenv("AWSETTINGS_OS_TIER_FILE", str(cfg))

    init_res = os_tier.ensure_os_defaults()
    assert Path(init_res["path"]) == cfg
    assert init_res["settings"]["tier"] == "aitheros"

    with pytest.raises(ValueError, match="os.tier must be one of"):
        os_tier.set_os_setting("os.tier", "invalid-tier")

    # Alias normalization (UpRizeOS -> upriseos) via CLI.
    assert cli.main(["set", "os.tier", "UpRizeOS"]) == 0
    assert cli.main(["get", "os.tier"]) == 0
    out = capsys.readouterr().out
    assert '"upriseos"' in out

    assert cli.main(["set", "os.b2_spend_gate", "true"]) == 0
    capsys.readouterr()
    assert cli.main(["--domain", "os", "list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    keys = {entry["key"]: entry["value"] for entry in payload["entries"]}
    assert keys["os.tier"] == "upriseos"
    assert keys["os.b2_spend_gate"] is True
    assert keys["os.require_awseal"] is True

    # Invalid value refused with exit 1.
    assert cli.main(["set", "os.tier", "bogus"]) == 1
    assert "REFUSED" in capsys.readouterr().out
