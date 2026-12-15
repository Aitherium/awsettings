"""Tests for the discord_openaw_mirror built-in awsettings domain."""
from __future__ import annotations

from awsettings.core import merge, redact
from awsettings.domains import get_domain


def test_discord_openaw_mirror_domain_syncs_guild_map_and_strips_keys():
    dom = get_domain("discord_openaw_mirror")
    assert dom.namespace == "awdiscord_openaw_mirror"

    local = {
        "version": 1,
        "enabled": True,
        "endpoint": "https://aither-tenant-platform.aithernet.workers.dev/api/tenants/mirror-discord",
        "rate_limit": {"max_per_minute": 30, "dedup_ttl_s": 3600},
        "guilds": {
            "g-tenant": {
                "slug": "e2e-u-618618",
                "enabled": True,
                "channels": ["ch-kb"],
                "include_threads": True,
            }
        },
        "platform_key": "must-never-leave",
        "api_key": "also-secret",
    }

    safe = redact(local, domain=dom)
    assert safe["enabled"] is True
    assert safe["guilds"]["g-tenant"]["slug"] == "e2e-u-618618"
    assert "platform_key" not in safe
    assert "api_key" not in safe

    merged = merge(
        {"version": 1, "enabled": False, "guilds": {}},
        {
            "enabled": True,
            "guilds": {"g-tenant": {"slug": "e2e-u-618618", "channels": ["ch-kb"]}},
            "platform_key": "injected-secret",
            "unknown_extra": 123,
        },
        domain=dom,
    )
    assert merged["enabled"] is True
    assert merged["guilds"]["g-tenant"]["slug"] == "e2e-u-618618"
    assert "platform_key" not in merged
    assert "unknown_extra" not in merged
