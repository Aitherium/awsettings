"""Tests for the native ``microsec`` policy domain in ``awsettings``."""
from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

import pytest
from awsettings import cli, microsec
from awsettings.core import merge, redact
from awsettings.domains import get_domain


def test_microsec_domain_registered_and_redacts_secrets_and_local_url():
    dom = get_domain("microsec")
    assert dom.name == "microsec"
    assert dom.namespace == "awmicrosec"
    assert dom.strict_inbound is True

    sample = {
        "version": 1,
        "enabled": True,
        "mode": "enforce",
        "auto_deploy": True,
        "cadence_hours": 3,
        "require_approval_for_prod": True,
        "llm_tier_policy": "sovereign_local",
        "tenant_id": "tnt_aitherium",
        "threat_feed_url": "http://127.0.0.1:8240",
        "api_key": "sk-secret",
        "private_key": "deadbeef",
    }
    sent = redact(sample, domain=dom)
    assert sent["mode"] == "enforce"
    assert sent["tenant_id"] == "tnt_aitherium"
    assert "api_key" not in sent
    assert "private_key" not in sent
    # Machine-local endpoint stays home on redact()
    assert "threat_feed_url" not in sent

    merged = merge(
        {"mode": "enforce", "threat_feed_url": "http://127.0.0.1:8240"},
        {"mode": "shadow", "api_key": "planted", "unknown_field": 1},
        domain=dom,
    )
    assert merged["mode"] == "shadow"
    assert merged["threat_feed_url"] == "http://127.0.0.1:8240"
    assert "api_key" not in merged
    assert "unknown_field" not in merged


def test_microsec_schema_validation_and_offline_local_fallback(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "microsec.json"
    monkeypatch.setenv("AWSETTINGS_MICROSEC_FILE", str(cfg))
    monkeypatch.setenv("AWSETTINGS_MICROSEC_OFFLINE", "1")

    # Defaults work even before file exists
    val, meta = microsec.get_microsec_setting("microsec.mode")
    assert val == "enforce"
    assert meta["remote_synced"] is False

    # Valid updates persist atomically
    res = microsec.set_microsec_setting("microsec.mode", "shadow")
    assert res["key"] == "microsec.mode"
    assert res["value"] == "shadow"
    assert cfg.is_file()
    assert json.loads(cfg.read_text(encoding="utf-8"))["mode"] == "shadow"

    res_cad = microsec.set_microsec_setting("cadence_hours", 6)
    assert res_cad["value"] == 6

    res_llm = microsec.set_microsec_setting("microsec.llm_tier_policy", "byok")
    assert res_llm["value"] == "byok"

    # Invalid values fail closed with ValueError
    with pytest.raises(ValueError):
        microsec.set_microsec_setting("microsec.mode", "invalid_mode")
    with pytest.raises(ValueError):
        microsec.set_microsec_setting("microsec.llm_tier_policy", "cloud_yolo")
    with pytest.raises(ValueError):
        microsec.set_microsec_setting("microsec.cadence_hours", 0)
    with pytest.raises(ValueError):
        microsec.set_microsec_setting("microsec.threat_feed_url", "ftp://bad")


def test_microsec_remote_get_and_put_sync_with_mock_threatfeed(tmp_path: Path, monkeypatch):
    state = {
        "tenant_id": "tnt_garg",
        "enabled": False,
        "mode": "shadow",
        "auto_deploy": False,
        "cadence_hours": 3,
        "require_approval_for_prod": True,
        "llm_tier_policy": "sovereign_local",
    }
    put_payloads: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # noqa: ARG002
            return

        def do_GET(self):
            if self.path == "/api/v1/microsec/tenants/tnt_garg":
                body = json.dumps({"ok": True, "tenant": state}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_PUT(self):
            if self.path == "/api/v1/microsec/tenants/tnt_garg/policy":
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                put_payloads.append(data)
                state.update(data)
                body = json.dumps({"ok": True, "tenant": state}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg = tmp_path / "microsec.json"
        monkeypatch.setenv("AWSETTINGS_MICROSEC_FILE", str(cfg))
        monkeypatch.delenv("AWSETTINGS_MICROSEC_OFFLINE", raising=False)

        microsec.set_microsec_setting("microsec.tenant_id", "tnt_garg", sync_remote=False)
        microsec.set_microsec_setting(
            "microsec.threat_feed_url", f"http://127.0.0.1:{port}", sync_remote=False
        )

        # GET merges live remote state
        mode, meta = microsec.get_microsec_setting("microsec.mode")
        assert mode == "shadow"
        assert meta["remote_synced"] is True

        # SET pushes PUT /api/v1/microsec/tenants/tnt_garg/policy
        res = microsec.set_microsec_setting("microsec.cadence_hours", 6)
        assert res["remote_synced"] is True
        assert put_payloads and put_payloads[-1]["cadence_hours"] == 6
        assert state["cadence_hours"] == 6
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_list_get_set_microsec(tmp_path: Path, monkeypatch, capsys):
    cfg = tmp_path / "microsec.json"
    monkeypatch.setenv("AWSETTINGS_MICROSEC_FILE", str(cfg))
    monkeypatch.setenv("AWSETTINGS_MICROSEC_OFFLINE", "1")

    rc_list = cli.main(["list"])
    assert rc_list == 0
    out_list = capsys.readouterr().out
    for key in microsec.MICROSEC_KEYS:
        assert f"microsec.{key} =" in out_list

    rc_get = cli.main(["get", "microsec.mode"])
    assert rc_get == 0
    assert json.loads(capsys.readouterr().out) == "enforce"

    rc_set = cli.main(["set", "microsec.mode", "shadow"])
    assert rc_set == 0
    capsys.readouterr()

    rc_get2 = cli.main(["--domain", "microsec", "get", "mode"])
    assert rc_get2 == 0
    assert json.loads(capsys.readouterr().out) == "shadow"
