"""The `hygiene` domain: portable autonomous host disk-hygiene thresholds.

Only safe numeric/boolean policy thresholds travel across machines. Machine-local
paths or commands are rejected by strict_inbound.
"""

from __future__ import annotations

from awsettings import core, domains


def test_hygiene_is_a_registered_domain(monkeypatch, tmp_path):
    target = tmp_path / "hygiene.json"
    monkeypatch.setenv("AW_HYGIENE_SETTINGS", str(target))
    dom = domains.get_domain("hygiene")
    assert dom.name == "hygiene"
    assert dom.namespace == "awhygiene"
    assert dom.locate() == target.resolve()
    assert dom.strict_inbound is True


def test_hygiene_only_syncs_portable_policy_keys():
    dom = domains.get_domain("hygiene")
    local = {
        "enabled": True,
        "warn_pct": 85,
        "critical_pct": 90,
        "orphan_buildah_hours": 2,
        "prune_dangling_hours": 2,
        "keep_rollbacks": 1,
        "clean_veil_staging": True,
        "worktree_prune": True,
        "clean_dev_caches": True,
        "local_paths": ["/var/cache/veil-build-1"],
        "shell_cmd": "rm -rf /",
    }
    redacted = core.redact(local, domain=dom)
    assert set(redacted.keys()) == {
        "enabled",
        "warn_pct",
        "critical_pct",
        "orphan_buildah_hours",
        "prune_dangling_hours",
        "keep_rollbacks",
        "clean_veil_staging",
        "worktree_prune",
        "clean_dev_caches",
    }
    assert "local_paths" not in redacted
    assert "shell_cmd" not in redacted


def test_hygiene_strict_inbound_ignores_non_policy_keys():
    dom = domains.get_domain("hygiene")
    here = {"enabled": True, "critical_pct": 90, "keep_rollbacks": 1}
    inbound = {
        "enabled": True,
        "critical_pct": 88,
        "keep_rollbacks": 2,
        "local_paths": ["/etc"],
        "exec": "bad",
    }
    merged = core.merge(here, inbound, domain=dom)
    assert merged["critical_pct"] == 88
    assert merged["keep_rollbacks"] == 2
    assert "local_paths" not in merged
    assert "exec" not in merged
