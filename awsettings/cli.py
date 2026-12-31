"""awsettings — your agent's permissions and config, following you to the next machine.

    awsettings status                 what is here, what is remote, what differs
    awsettings pull                   remote -> local (union; never drops a deny)
    awsettings --domain aitherzero pull --host <old>   rebuild: another host's copy
    awsettings push                   local  -> remote (credentials stripped)
    awsettings --domain companions pull [--restore-memories]
                                      recreate missing companions (+ their memories)
    awsettings hook install           run it automatically from now on
    awsettings hook uninstall
    awsettings backends               which model backends this box can launch
    awsettings backends --probe       ...and which of them will actually answer
    awsettings preflight <profile>    can a session launch on this one? 0 yes 1 no 2 unsure
    awsettings network check          wired NIC power saving + gateway ping: 0 ok 1 drift 2 unsure
    awsettings network apply          turn wired NIC power saving off (one UAC / sudo prompt)
    awsettings proton status          Proton Pass / Drive escrow / Lumo settings and live probes
    awsettings proton doctor          Proton Pass / Drive / PAT expiry / SoD health checks
    awsettings antigravity show       Google Antigravity runtime (awnix|windows) & provider mode
    awsettings --self-test

Exit **0** did the thing · **1** a rule refused it · **2** could not judge — the
profile was unreachable, or a settings file would not parse. Never 0 for "I could
not look": a sync that silently did nothing and one that had nothing to do are
the same green run otherwise, and telling them apart is the whole point.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from . import (
    __version__,
    antigravity,
    microsec,
    network,
    os_tier,
    personal,
    preset,
    proton,
    world_model,
)
from .backends import CouldNotJudgeError as BackendsCouldNotJudgeError
from .backends import ProbeVerdict as BackendProbeVerdict
from .backends import discover as discover_backends
from .backends import load_profiles_for_probe, vault_lookup
from .backends import probe as probe_backend
from .backends import probe_self_test as backends_probe_self_test
from .backends import self_test as backends_self_test
from .core import SECRET_KEYS, diff_summary, merge, redact
from .domains import (
    all_domains,
    claude_namespace,
    custom_domains_path,
    get_domain,
    remove_custom_domain,
    save_custom_domain,
)
from .hooks import install_to, installed, uninstall_from
from .profile import ProfileRejectedError, missing_paths, resolve
from .store import (
    CouldNotRunError,
    known_marketplaces,
    local_settings_path,
    read_json,
    write_json,
)
from .trust import UntrustedProfileError

DEBOUNCE_STAMP = Path.home() / ".awsettings" / "last-push"
DEBOUNCE_SECONDS = 5.0


def _root(args) -> Path | None:
    if args.user:
        return None
    return Path(args.root or os.getcwd())


def _dom(args):
    try:
        return get_domain(getattr(args, "domain", None))
    except KeyError as exc:
        # An unknown domain is "could not judge", never a fall-back to the default:
        # syncing the WRONG file and printing ok is the worst thing this can do.
        raise CouldNotRunError(str(exc.args[0])) from exc


def _namespace(dom, args) -> str:
    """The hub namespace this invocation reads and writes. The claude domain has one
    per project and a separate one for ``--user``; every other domain is per user."""
    from .store import member_namespace

    if dom.name == "claude":
        return member_namespace(claude_namespace(_root(args)))
    return member_namespace(dom.namespace)


def _stamp(dom, args=None) -> Path:
    """One debounce stamp per domain and scope, so a push of one file cannot swallow
    the push of another that happened inside the same five seconds."""
    if dom.name == "claude":
        if args is not None and args.user:
            return DEBOUNCE_STAMP.with_name("last-push-user")
        return DEBOUNCE_STAMP
    return DEBOUNCE_STAMP.with_name(f"last-push-{dom.name}")


# A hook push whose content matches the last successful push is skipped, unless that
# push is older than this (so a hub that lost the blob is still healed hourly).
UNCHANGED_RESEND_SECONDS = 3600


def _content_stamp(stamp: Path, target: Path | None = None) -> Path:
    """Per pushed FILE: git worktrees of one repo share a namespace and a debounce
    stamp but each has its own settings.local.json, so one marker per stamp let two
    worktrees with different files overwrite each other's marker and push forever."""
    if target is None:
        return stamp.with_name(stamp.name + ".sha256")
    key = hashlib.sha256(str(Path(target).resolve()).lower().encode("utf-8")).hexdigest()[:12]
    return stamp.with_name(f"{stamp.name}.{key}.sha256")


def _unchanged_since_last_push(stamp: Path, digest: str, target: Path | None = None) -> bool:
    marker = _content_stamp(stamp, target)
    try:
        fresh = time.time() - marker.stat().st_mtime < UNCHANGED_RESEND_SECONDS
        return fresh and marker.read_text(encoding="utf-8").strip() == digest
    except OSError:
        return False


# A hook push that could not reach the store holds the next hook pushes this long. A
# failed push writes no debounce stamp, so on 2026-10-26, with the store answering 503
# for hours, every tool call in every session paid the dead round trip (~1.2-1.8 s).
FAILED_PUSH_BACKOFF_SECONDS = 120


def _failed_stamp(stamp: Path) -> Path:
    return stamp.with_name(stamp.name + ".failed")


def _backing_off(stamp: Path) -> bool:
    try:
        age = time.time() - _failed_stamp(stamp).stat().st_mtime
    except OSError:
        return False        # no failure on record
    return age < FAILED_PUSH_BACKOFF_SECONDS


def _note_failed_push(stamp: Path) -> None:
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        _failed_stamp(stamp).write_text(str(time.time()), encoding="utf-8")
    except OSError as exc:
        # Without the stamp the next hook just retries: slower, never wrong.
        print(f"awsettings: backoff stamp not written ({exc})", file=sys.stderr)


def _clear_failed_push(stamp: Path) -> None:
    failed = _failed_stamp(stamp)
    if not failed.exists():
        return
    try:
        failed.unlink()
    except OSError as exc:
        print(f"awsettings: stale backoff stamp kept ({exc})", file=sys.stderr)


def _opaque(args, dom, fn) -> int:
    """Run one hostfile command for an opaque (one-copy-per-host) domain."""
    target = dom.locate(_root(args))
    backend = resolve(args.url, args.profile, namespace=_namespace(dom, args))
    return fn(args, dom, backend, target)


def _plugin_trust(backend) -> dict:
    """What core.merge needs to judge arriving plugins: did the blob's seal verify,
    and which marketplaces does this machine's own plugin registry already hold."""
    return {"sealed": bool(getattr(backend, "last_sealed", False)),
            "known_marketplaces": known_marketplaces()}


def _run_all_domains(args, fn) -> int:
    """Run ``status``, ``pull``, or ``push`` across every present non-opaque user domain.

    Returns 0 when every domain succeeded, else the highest non-zero exit code.
    """
    rc = 0
    for name, dom in sorted(all_domains().items()):
        if dom.opaque or name == "claude":
            continue
        target = dom.locate(None)
        if args.cmd == "push" and not target.is_file():
            continue
        sub_args = argparse.Namespace(**vars(args))
        sub_args.domain = name
        sub_args.all_domains = False
        if not args.quiet:
            print(f"[{name}]")
        try:
            code = fn(sub_args)
        except UntrustedProfileError as exc:
            print(f"REFUSED [{name}]: {exc}")
            code = 2
        except CouldNotRunError as exc:
            print(f"DEAD [{name}]: {exc}")
            code = 2
        rc = max(rc, code)
    return rc


def cmd_status(args) -> int:
    if getattr(args, "all_domains", False):
        return _run_all_domains(args, cmd_status)
    dom = _dom(args)
    if dom.opaque:
        from .hostfile import cmd_status as opaque_status
        return _opaque(args, dom, opaque_status)
    target = dom.locate(_root(args))
    try:
        backend = resolve(args.url, args.profile, namespace=_namespace(dom, args))
    except CouldNotRunError as exc:
        # A failing credential helper still has a resolved remote; name it, or the
        # report says "DEAD" without saying WHAT it could not reach.
        from .profile import resolve_url
        print(f"local:  {target}")
        print(f"remote: {resolve_url(args.url) or 'file'} [{_namespace(dom, args)}]")
        print(f"DEAD: {exc}")
        return 2
    local = read_json(target)
    try:
        remote = backend.get()
    except CouldNotRunError as exc:
        print(f"local:  {target}")
        print(f"remote: {backend.describe()}")
        print(f"DEAD: {exc}")
        return 2
    merged = merge(local, remote, domain=dom, **_plugin_trust(backend))
    lines = diff_summary(local, merged, domain=dom)
    print(f"domain: {dom.name} -- {dom.summary}")
    print(f"local:  {target} ({'present' if target.is_file() else 'absent'})")
    print(f"remote: {backend.describe()}")
    if dom.hookable:
        print(f"hooks:  {', '.join(installed(local)) or 'not installed'}")
    if not lines:
        print("in step: a pull would change nothing")
        return 0
    print(f"a pull would apply {len(lines)} change(s):")
    for ln in lines:
        print("  " + ln)
    return 0


def _env_flag(name: str) -> bool:
    import os
    return (os.getenv(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _refresh_trust_if_stale(args) -> None:
    """Best effort before a pull: a failed refresh keeps the cached device list."""
    from . import config, devices
    if not config.get("AWSETTINGS_KEYS_URL") or not devices.stale():
        return
    try:
        devices.refresh()
    except CouldNotRunError as exc:
        if not args.quiet:
            print(f"note: device list not refreshed ({exc}); using the cached one")


def cmd_trust(args) -> int:
    from . import devices
    from .trust import trusted_keys
    if args.action == "refresh":
        try:
            keys = devices.refresh()
        except CouldNotRunError as exc:
            print(f"DEAD: {exc}")
            return 2
        print(f"trusting {len(keys)} enrolled device(s)")
        for k in keys:
            print(f"  {k.get('device_id', '?')}  {k['seal_pubkey'][:16]}...")
        return 0
    keys = trusted_keys()
    print(f"{len(keys)} trusted key(s)")
    for k in keys:
        print(f"  {k[:16]}...")
    return 0


def cmd_enroll(args) -> int:
    """Configure this machine for signed sync. Called by `adk enroll` after the
    device is registered; safe to re-run."""
    from . import config, devices
    if not (args.token_file or args.token_command):
        print("REFUSED: give --token-command or --token-file: without a bearer every "
              "request is anonymous and the store answers 401")
        return 1
    # This device always trusts its own key, so its own pushes verify offline.
    from .trust import _load_awseal
    own = ""
    mod = _load_awseal()
    if mod is not None:
        try:
            own = mod.public_key_hex()
        except Exception:                                      # noqa: BLE001
            own = ""
    path = config.save({
        "url": args.url,
        "keys_url": args.keys_url,
        "token_file": args.token_file,
        "token_command": args.token_command,
        "sign": True if own else None,
        "public_key": own or None,
    })
    print(f"wrote {path}")
    try:
        keys = devices.refresh()
        print(f"trusting {len(keys)} enrolled device(s)")
    except CouldNotRunError as exc:
        keys = []
        print(f"note: device list not fetched yet ({exc}); `awsettings trust refresh` later")
    # Require a seal only once the device list is real. Requiring it with nobody
    # trusted would refuse every pull on every device: sync dead, labelled secure.
    config.save({"require_seal": True if keys else None})
    if not keys:
        print("note: unsigned profiles still accepted until the device list loads")
    if not args.no_hooks:
        try:
            dom = _dom(args)
            if dom.hookable:
                install_to(local_settings_path(_root(args)))
            print("hooks installed")
        except Exception as exc:                               # noqa: BLE001
            print(f"note: hooks not installed ({exc})")
    return 0


def cmd_pull(args) -> int:
    if getattr(args, "all_domains", False):
        return _run_all_domains(args, cmd_pull)
    dom = _dom(args)
    if dom.opaque:
        from .hostfile import cmd_pull as opaque_pull
        _refresh_trust_if_stale(args)
        return _opaque(args, dom, opaque_pull)
    target = dom.locate(_root(args))
    backend = resolve(args.url, args.profile, namespace=_namespace(dom, args))
    _refresh_trust_if_stale(args)
    try:
        local = read_json(target)
        remote = backend.get()
    except CouldNotRunError as exc:
        # Offline is the normal state of a laptop. Say so and keep the local file.
        if not args.quiet:
            print(f"DEAD: {exc}")
        return 2
    merged = merge(local, remote, prune_denies=args.prune_denies, domain=dom,
                   **_plugin_trust(backend))
    lines = diff_summary(local, merged, domain=dom)
    if not lines:
        if not args.quiet:
            print("already in step")
    elif args.dry_run:
        print(f"would apply {len(lines)} change(s) to {target}:")
        for ln in lines:
            print("  " + ln)
    else:
        write_json(target, merged)
        if not args.quiet:
            print(f"applied {len(lines)} change(s) to {target}:")
            for ln in lines:
                print("  " + ln)
    # Runs even when the file was already in step: a machine that pulled the
    # index before its roster existed still needs the folders it describes.
    if dom.after_pull is not None:
        return dom.after_pull(merged, args)
    return 0


def cmd_push(args) -> int:
    if getattr(args, "all_domains", False):
        return _run_all_domains(args, cmd_push)
    dom = _dom(args)
    stamp = _stamp(dom, args)
    if args.debounce:
        try:
            recent = time.time() - stamp.stat().st_mtime < DEBOUNCE_SECONDS
        except OSError:
            recent = False      # no stamp yet: nothing to debounce against
        if recent:
            return 0
        if _backing_off(stamp):
            # The push that started the backoff already reported the failure.
            return 0
    if dom.opaque:
        from .hostfile import cmd_push as opaque_push
        rc = _opaque(args, dom, opaque_push)
        if rc == 0 and not args.dry_run:
            stamp.parent.mkdir(parents=True, exist_ok=True)
            stamp.write_text(str(time.time()), encoding="utf-8")
        return rc
    target = dom.locate(_root(args))
    scan_note: list[str] = []
    try:
        if dom.refresh is not None and not args.dry_run:
            # The file mirrors a source (companions: the roster dir); catch it up
            # first so a push sends what is actually there. Local write only.
            dom.refresh(target)
            local = read_json(target)
        elif dom.refresh_preview is not None and args.dry_run:
            # Same scan, nothing written: the dry run shows what WOULD travel.
            before = read_json(target)
            local = dom.refresh_preview(target)
            if local != before:
                scan_note = diff_summary(before, local, domain=dom)
        else:
            local = read_json(target)
    except CouldNotRunError as exc:
        if not args.quiet:
            print(f"DEAD: {exc}")
        return 2
    snapshot = redact(local, domain=dom)
    # The PostToolUse hook pushes after EVERY tool call in every session; the 5 s
    # debounce only rate-limits that. Re-sending identical settings rewrote the
    # owner's directory entry (a 150 KB attribute) every few seconds on 2026-10-19,
    # ~150 MB/day of changelog, and the hub's directory service crash-looped under it.
    digest = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    if args.debounce and not args.dry_run and _unchanged_since_last_push(stamp, digest, target):
        return 0
    # Resolve the store and its credential ONLY once a push will really happen.
    # Measured 2026-10-26: resolve() spends ~0.8-1.3 s in a token subprocess, and it
    # used to run BEFORE the unchanged-settings skip, so every tool call in every
    # session paid it even when there was nothing to send.
    backend = resolve(args.url, args.profile, namespace=_namespace(dom, args))
    from . import config as _config
    if getattr(args, "sign", False) or _config.flag("AWSETTINGS_SIGN"):
        from .trust import UntrustedProfileError, seal
        try:
            snapshot = seal(snapshot)
        except UntrustedProfileError as exc:
            # Never fall back to an unsigned push: every machine that requires a
            # seal would refuse it, and the rest would apply it unverified.
            print(f"REFUSED: {exc}")
            return 1
    if args.dry_run:
        if scan_note:
            # stderr: stdout stays the exact JSON that would travel.
            print(f"the pre-push roster scan would update {target} "
                  f"({len(scan_note)} change(s)):", file=sys.stderr)
            for ln in scan_note:
                print("  " + ln, file=sys.stderr)
        print(json.dumps(snapshot, indent=2))
        return 0
    try:
        backend.put(snapshot)
    except CouldNotRunError as exc:
        if args.debounce:
            _note_failed_push(stamp)
        if not args.quiet:
            print(f"DEAD: {exc}")
        return 2
    except ProfileRejectedError as exc:
        # Printed even under --quiet: the server said yes and kept less than it was
        # given, which is the one push outcome that must never be silent.
        print(f"REFUSED: {exc}")
        for path in exc.dropped:
            print(f"  dropped: {path}")
        return 1
    stamp.parent.mkdir(parents=True, exist_ok=True)
    stamp.write_text(str(time.time()), encoding="utf-8")
    _content_stamp(stamp, target).write_text(digest, encoding="utf-8")
    _clear_failed_push(stamp)
    if not args.quiet:
        kept = sorted(snapshot)
        dropped = sorted(k for k in local if k not in snapshot)
        print(f"pushed {len(kept)} key(s) to {backend.describe()}")
        if kept:
            print("  sent:    " + ", ".join(kept))
        if dropped:
            print("  kept local: " + ", ".join(dropped))
    return 0


def cmd_backends(args) -> int:
    """Report which model backends this machine can launch a session on.

    READ-ONLY, and deliberately so. A backend override is session-scoped by
    design: it lives in the environment of the process being launched and
    nowhere else. This command therefore prints how to launch and changes
    nothing -- `awsettings` syncs profile DEFINITIONS between machines, never an
    active override, and conflating the two is how a backend outlives the
    session that wanted it.
    """
    try:
        found = discover_backends()
    except BackendsCouldNotJudgeError as exc:
        # A present-but-unreadable profile file is not an empty roster.
        print(f"DEAD: {exc}")
        return 2

    probes: dict = {}
    if args.probe:
        # LAUNCHABLE and WORKING are different questions and the second one costs
        # a request, so it is opt-in. Without it this command would either be slow
        # for callers that only want the roster, or would answer the easy question
        # while looking like it answered the hard one.
        profiles = load_profiles_for_probe()
        for backend in found:
            if not backend.launchable:
                continue
            if not backend.base_url or not backend.model:
                # The harness default authenticates through its own sign-in,
                # which nothing here can see. Probing it can only ever return
                # UNKNOWN, and reporting that as DEAD would make this command
                # exit non-zero on every healthy machine -- an always-red check
                # is one people stop reading, which is how the real failures get
                # missed. Not probeable is a different statement from broken.
                continue
            token = vault_lookup(backend, profiles)
            probes[backend.id] = probe_backend(
                backend, token=token, use_cache=not args.no_cache
            )

    if args.json:
        rows = []
        for backend in found:
            row = backend.as_dict()
            hit = probes.get(backend.id)
            if hit is not None:
                row["probe"] = hit.as_dict()
            rows.append(row)
        print(json.dumps(rows, indent=2))
        return 0

    print(f"Backends this machine can launch ({len(found)}):")
    for backend in found:
        mark = "  " if backend.launchable else "! "
        launcher = backend.launcher or "-"
        model = backend.model or "(the account you are signed in as)"
        line = f"{mark}{backend.id:22} {launcher:10} {model}"
        hit = probes.get(backend.id)
        if hit is not None:
            flag = "ok" if hit.usable else "DEAD"
            line += f"   [{flag}: {hit.verdict.value}"
            line += f", {hit.latency_ms}ms]" if hit.latency_ms else "]"
        elif args.probe and backend.launchable:
            line += "   [not probeable: its own sign-in]"
        print(line)
        if backend.hint:
            print(f"    {backend.hint}")
        if hit is not None and hit.detail:
            print(f"    {hit.detail}")

    unlaunchable = [b for b in found if not b.launchable]
    if unlaunchable:
        print()
        print(f"  ! {len(unlaunchable)} configured but not launchable from here")
    if probes:
        dead = [i for i, pr in probes.items() if not pr.usable]
        if dead:
            print()
            print(f"  ! probed DEAD: {', '.join(sorted(dead))}")
            # Exit 1, not 0. A roster listing a backend that cannot answer is the
            # exact state this command exists to surface, and a caller scripting
            # a preflight needs a non-zero to act on.
            return 1
    return 0


def cmd_preflight(args) -> int:
    """Can a session launch on ONE named backend and answer a turn?

    Built for a LAUNCHER to call, which shapes everything about it: one line of
    output, and an exit code a shell can branch on.

        0  usable -- go
        1  definitively not usable, and the reason is on stdout
        2  could not judge

    Exit 2 is separate from exit 1 on purpose. A launcher must not fall back to
    another backend because a probe timed out; that would move a user off the
    model they asked for on the strength of a flaky network. Only a definite
    verdict earns a fallback.

    $AWSETTINGS_PROBE_TOKEN short-circuits the key lookup, so a switcher that has
    already resolved the credential does not pay for a second vault round trip.
    """
    profiles = load_profiles_for_probe()
    try:
        found = discover_backends()
    except BackendsCouldNotJudgeError as exc:
        print(f"could not judge: {exc}")
        return 2

    wanted = args.profile
    match = [b for b in found if b.id == wanted] or [b for b in found if b.launcher == wanted]
    if not match:
        print(f"could not judge: no backend named '{wanted}' on this machine")
        return 2
    backend = match[0]

    if not backend.base_url or not backend.model:
        # The harness default. Nothing here can see its sign-in, and a launcher
        # asking about it should proceed rather than be blocked by a probe that
        # is structurally unable to answer.
        print(f"{backend.id}: the harness default; its own sign-in decides, not this check")
        return 0

    token = os.environ.get("AWSETTINGS_PROBE_TOKEN") or vault_lookup(backend, profiles)
    hit = probe_backend(backend, token=token, use_cache=not args.no_cache)
    suffix = f" ({hit.detail})" if hit.detail else ""
    cached = " [cached]" if hit.cached else ""
    if hit.usable:
        print(f"{backend.id}: {hit.verdict.value}{suffix}{cached}")
        return 0
    if hit.verdict is BackendProbeVerdict.UNKNOWN:
        print(f"{backend.id}: could not judge -- {hit.verdict.value}{suffix}{cached}")
        return 2
    print(f"{backend.id}: {hit.verdict.value}{suffix}{cached}")
    return 1


def _csv_items(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for raw in values or []:
        for part in raw.split(","):
            s = part.strip()
            if s and s not in out:
                out.append(s)
    return out


def cmd_domains(args) -> int:
    """List domains, or add/remove declarative custom domains in ~/.awsettings/domains.json."""
    action = getattr(args, "domains_action", None)
    if action == "add":
        home_subkeys: dict[str, list[str]] = {}
        for item in _csv_items(getattr(args, "home_subkey", None)):
            if "." not in item:
                print(f"REFUSED: --home-subkey {item!r} must have 'top.sub' form")
                return 1
            top, sub = item.split(".", 1)
            top, sub = top.strip(), sub.strip()
            if not top or not sub:
                print(f"REFUSED: --home-subkey {item!r} must have 'top.sub' form")
                return 1
            home_subkeys.setdefault(top, [])
            if sub not in home_subkeys[top]:
                home_subkeys[top].append(sub)
        spec = {
            "path": args.file,
            "summary": args.summary or "",
            "synced_keys": _csv_items(args.sync),
            "secret_keys": _csv_items(args.secret),
            "home_subkeys": home_subkeys,
            "union_arrays": _csv_items(args.union),
            "one_way": _csv_items(args.one_way),
            "deep": bool(args.deep),
        }
        try:
            dom = save_custom_domain(args.name, spec, overwrite=bool(args.force))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not args.quiet:
            print(f"added custom domain {dom.name!r} -> {dom.locate(None)}")
            print(f"  namespace: {dom.namespace}")
            print(f"  synced:    {', '.join(sorted(dom.synced_keys))}")
            print(f"  registry:  {custom_domains_path()}")
        return 0

    if action == "remove":
        try:
            removed = remove_custom_domain(args.name)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not removed:
            print(f"REFUSED: no custom domain named {args.name!r}")
            return 1
        if not args.quiet:
            name_norm = args.name.strip().lower()
            print(f"removed custom domain {name_norm!r} from {custom_domains_path()}")
        return 0

    rows = []
    for name, dom in sorted(all_domains().items()):
        path = dom.locate(_root(args))
        rows.append({
            "domain": name, "namespace": _namespace(dom, args), "summary": dom.summary,
            "path": str(path), "present": path.is_file(),
            "custom": bool(getattr(dom, "custom", False)),
            "stays_home": sorted(dom.secret_keys) + sorted(
                f"{k}.{s}" for k, subs in dom.home_subkeys.items() for s in subs),
        })
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        mark = "present" if row["present"] else "absent"
        tag = " [custom]" if row["custom"] else ""
        print(f"{row['domain']:<8} {row['summary']}{tag}")
        print(f"         {row['path']} ({mark})")
        print(f"         stays home: {', '.join(row['stays_home']) or 'nothing'}")
    return 0


def _split_path(dotted: str) -> list[str]:
    """`actors."claude_code:7f3a".volume` -> three segments. A segment that itself
    contains a dot or a colon is written in double quotes, the same way the desktop
    app's own provenance strings print it."""
    segs: list[str] = []
    buf = ""
    quoted = False
    for ch in dotted:
        if ch == '"':
            quoted = not quoted
        elif ch == "." and not quoted:
            segs.append(buf)
            buf = ""
        else:
            buf += ch
    segs.append(buf)
    if quoted or any(not s for s in segs):
        raise CouldNotRunError(f"cannot parse key path {dotted!r}")
    return segs


def _is_microsec_key(path: str, domain_name: str) -> bool:
    p = (path or "").strip()
    return domain_name == "microsec" or p == "microsec" or p.startswith("microsec.")


def _is_world_model_key(path: str, domain_name: str) -> bool:
    p = (path or "").strip()
    return domain_name == "world_model" or p == "world_model" or p.startswith("world_model.")


def _is_proton_key(path: str, domain_name: str) -> bool:
    p = (path or "").strip()
    return domain_name == "proton" or p == "proton" or p.startswith("proton.")


def _is_os_key(path: str, domain_name: str) -> bool:
    p = (path or "").strip()
    return domain_name == "os" or p == "os" or p.startswith("os.")


def cmd_list(args) -> int:
    """List settings keys and effective values (including microsec, world_model, proton & os)."""
    sync_remote = not getattr(args, "no_remote", False)
    dom = _dom(args)
    rows: list[dict] = []

    ms_rows, ms_meta = microsec.list_microsec_entries(sync_remote=sync_remote)
    if dom.name == "microsec":
        rows.extend(ms_rows)
    elif dom.name == "world_model":
        wm_rows, wm_meta = world_model.list_world_model_entries(root=_root(args))
        rows.extend(wm_rows)
        if getattr(args, "json", False):
            out = json.dumps(
                {"entries": rows, "world_model": wm_meta},
                indent=2,
                ensure_ascii=False,
            )
            print(out)
            return 0
        for row in rows:
            val_str = json.dumps(row["value"], ensure_ascii=False)
            print(f"{row['key']} = {val_str}")
        return 0
    elif dom.name == "proton":
        p_rows, p_meta = proton.list_proton_entries(root=_root(args))
        rows.extend(p_rows)
        if getattr(args, "json", False):
            out = json.dumps(
                {"entries": rows, "proton": p_meta},
                indent=2,
                ensure_ascii=False,
            )
            print(out)
            return 0
        for row in rows:
            val_str = json.dumps(row["value"], ensure_ascii=False)
            print(f"{row['key']} = {val_str}")
        return 0
    elif dom.name == "os":
        os_rows, os_meta = os_tier.list_os_entries(root=_root(args))
        rows.extend(os_rows)
        if getattr(args, "json", False):
            out = json.dumps(
                {"entries": rows, "os": os_meta},
                indent=2,
                ensure_ascii=False,
            )
            print(out)
            return 0
        for row in rows:
            val_str = json.dumps(row["value"], ensure_ascii=False)
            print(f"{row['key']} = {val_str}")
        return 0
    else:
        rows.extend(ms_rows)
        if not dom.opaque:
            target = dom.locate(_root(args))
            if target.is_file():
                try:
                    data = read_json(target)
                except CouldNotRunError:
                    data = {}
                for k in sorted(data):
                    if k in dom.secret_keys:
                        continue
                    rows.append({
                        "key": f"{dom.name}.{k}" if dom.name != "claude" else k,
                        "domain": dom.name,
                        "value": data[k],
                    })

    if getattr(args, "json", False):
        print(json.dumps({"entries": rows, "microsec": ms_meta}, indent=2, ensure_ascii=False))
        return 0

    for row in rows:
        val_str = json.dumps(row["value"], ensure_ascii=False)
        print(f"{row['key']} = {val_str}")
    return 0


def cmd_get(args) -> int:
    dom = _dom(args)
    if _is_microsec_key(args.path, dom.name):
        sync_remote = not getattr(args, "no_remote", False)
        raw_path = (args.path or "").strip()
        if not raw_path or raw_path == "microsec":
            eff, _meta = microsec.load_microsec_settings(sync_remote=sync_remote)
            print(json.dumps(eff, indent=2, ensure_ascii=False))
            return 0
        try:
            val, _meta = microsec.get_microsec_setting(raw_path, sync_remote=sync_remote)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        print(json.dumps(val, indent=2, ensure_ascii=False))
        return 0
    if _is_world_model_key(args.path, dom.name):
        raw_path = (args.path or "").strip()
        if not raw_path or raw_path == "world_model":
            eff, _meta = world_model.load_world_model_settings(root=_root(args))
            print(json.dumps(eff, indent=2, ensure_ascii=False))
            return 0
        try:
            val, _meta = world_model.get_world_model_setting(raw_path, root=_root(args))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        print(json.dumps(val, indent=2, ensure_ascii=False))
        return 0
    if _is_proton_key(args.path, dom.name):
        raw_path = (args.path or "").strip()
        if not raw_path or raw_path == "proton":
            eff, _meta = proton.load_proton_settings(root=_root(args))
            print(json.dumps(eff, indent=2, ensure_ascii=False))
            return 0
        try:
            val, _meta = proton.get_proton_setting(raw_path, root=_root(args))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        print(json.dumps(val, indent=2, ensure_ascii=False))
        return 0
    if _is_os_key(args.path, dom.name):
        raw_path = (args.path or "").strip()
        if not raw_path or raw_path == "os":
            eff, _meta = os_tier.load_os_settings(root=_root(args))
            print(json.dumps(eff, indent=2, ensure_ascii=False))
            return 0
        try:
            val, _meta = os_tier.get_os_setting(raw_path, root=_root(args))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        print(json.dumps(val, indent=2, ensure_ascii=False))
        return 0
    if dom.opaque:
        from .hostfile import cmd_get as opaque_get
        return _opaque(args, dom, opaque_get)
    target = dom.locate(_root(args))
    cur = read_json(target)
    if args.path:
        for seg in _split_path(args.path):
            if not isinstance(cur, dict) or seg not in cur:
                print(f"unset: {args.path} in {target}")
                return 1
            cur = cur[seg]
    print(json.dumps(cur, indent=2, ensure_ascii=False))
    return 0


def cmd_set(args) -> int:
    """Write ONE value into the domain's local file, atomically.

    The value is JSON (`0.4`, `true`, `"nova"`, `null`). `null` is meaningful, not
    a delete: it is an explicit "unset" that survives a merge, which is the only way
    un-setting a field can reach the other machines. The file's owner validates on
    load -- this does not second-guess a schema it does not own.
    """
    dom = _dom(args)
    if _is_microsec_key(args.path, dom.name):
        try:
            parsed_val = json.loads(args.value)
        except json.JSONDecodeError:
            parsed_val = args.value
        sync_remote = not getattr(args, "no_remote", False)
        try:
            res = microsec.set_microsec_setting(
                args.path, parsed_val, sync_remote=sync_remote
            )
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not args.quiet:
            sync_note = " (synced to threat feed)" if res["remote_synced"] else " (saved locally)"
            print(f"set {res['key']} = {json.dumps(res['value'])} in {res['path']}{sync_note}")
        return 0
    if _is_world_model_key(args.path, dom.name):
        try:
            parsed_val = json.loads(args.value)
        except json.JSONDecodeError:
            parsed_val = args.value
        try:
            res = world_model.set_world_model_setting(args.path, parsed_val, root=_root(args))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not args.quiet:
            print(f"set {res['key']} = {json.dumps(res['value'])} in {res['path']}")
        return 0
    if _is_proton_key(args.path, dom.name):
        try:
            parsed_val = json.loads(args.value)
        except json.JSONDecodeError:
            parsed_val = args.value
        try:
            res = proton.set_proton_setting(args.path, parsed_val, root=_root(args))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not args.quiet:
            print(f"set {res['key']} = {json.dumps(res['value'])} in {res['path']}")
        return 0
    if _is_os_key(args.path, dom.name):
        try:
            parsed_val = json.loads(args.value)
        except json.JSONDecodeError:
            parsed_val = args.value
        try:
            res = os_tier.set_os_setting(args.path, parsed_val, root=_root(args))
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        if not args.quiet:
            print(f"set {res['key']} = {json.dumps(res['value'])} in {res['path']}")
        return 0
    if dom.opaque:
        print(f"REFUSED: the {dom.name!r} file is opaque PowerShell data; edit "
              f"{dom.locate(_root(args))} itself, then `awsettings --domain {dom.name} push`")
        return 1
    target = dom.locate(_root(args))
    segs = _split_path(args.path)
    if segs[0] in dom.secret_keys:
        print(f"REFUSED: {segs[0]!r} is a credential key; this tool does not write one")
        return 1
    try:
        value = json.loads(args.value)
    except json.JSONDecodeError:
        # A bare word is a string: `awsettings set voice.defaultVoice nova` should
        # not need shell-escaped quotes to mean the obvious thing.
        value = args.value
    data = read_json(target)
    before = json.loads(json.dumps(data))
    cur = data
    for seg in segs[:-1]:
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[seg] = nxt
        cur = nxt
    cur[segs[-1]] = value
    if dom.name in ("desk", "mods", "memory", "companions") and "version" not in data:
        data["version"] = 1
    if before == data:
        if not args.quiet:
            print("already set")
        return 0
    write_json(target, data)
    if not args.quiet:
        print(f"set {args.path} = {json.dumps(value)} in {target}")
        if segs[0] not in dom.synced_keys:
            print("  note: this key stays on this machine; a push will not send it")
        elif segs[0] in dom.home_subkeys and len(segs) > 1 \
                and segs[1] in dom.home_subkeys[segs[0]]:
            print("  note: this key stays on this machine; a push will not send it")
    return 0


def cmd_hook(args) -> int:
    dom = _dom(args)
    if not dom.hookable:
        print(f"REFUSED: the {dom.name!r} domain has no session hooks to install into; "
              f"run `awsettings --domain {dom.name} pull` from whatever starts that app")
        return 1
    target = local_settings_path(_root(args))
    if args.action == "install":
        path, evs = install_to(target)
        print(f"installed into {path}: {', '.join(evs) or 'nothing'}")
        print("  SessionStart -> pull   (a new machine is stale before its first tool call)")
        print("  PostToolUse  -> push   (debounced; a rule you approve here is on its way)")
        print("  PreToolUse   -> guard  (Bash/PowerShell: no hand-rolled scripts, no bare "
              "processes; names the platform lane instead)")
        return 0
    path, evs = uninstall_from(target)
    print(f"removed from {path}; still installed: {', '.join(evs) or 'nothing'}")
    return 0


def self_test() -> int:
    """Offline proof of the properties that can do harm. No network, no profile."""
    import tempfile
    problems: list[str] = []

    # --- redaction: by NAME, not by shape --------------------------------
    src = {
        "env": {"OPENAI_API_KEY": "sk-real"},
        "apiKeyHelper": "/bin/print-my-token",
        "sandbox": {"enabled": True, "credentials": {"envVars": [{"name": "X"}]}},
        "permissions": {"allow": ["Bash(git *)"]},
        "someLocalExperiment": 1,
    }
    red = redact(src)
    for k in ("env", "apiKeyHelper"):
        if k in red:
            problems.append(f"redact() let the credential key {k!r} through")
    # Both halves, because the first alone passes VACUOUSLY when `sandbox` is not
    # synced at all — which is exactly the state this shipped in, making the guard
    # unreachable while its check stayed green.
    if "sandbox" not in red:
        problems.append("redact() dropped `sandbox` entirely, so the credential-subkey "
                        "guard is unreachable — a protection nothing can run")
    elif "credentials" in red["sandbox"]:
        problems.append("redact() left sandbox.credentials in the snapshot")
    elif red["sandbox"].get("enabled") is not True:
        problems.append("redact() stripped more of `sandbox` than the credentials")
    if "someLocalExperiment" in red:
        problems.append("redact() pushed an unknown local key instead of leaving it home")
    if src["env"]["OPENAI_API_KEY"] != "sk-real":
        problems.append("redact() MUTATED its input")

    # --- merge: union, not replace ---------------------------------------
    local = {"permissions": {"allow": ["Bash(local *)"], "deny": ["Bash(rm -rf *)"]},
             "enabledMcpjsonServers": ["aitheros"], "env": {"S": "keep"}}
    remote = {"permissions": {"allow": ["Bash(portal *)"]},
              "enabledMcpjsonServers": ["awsh"]}
    m = merge(local, remote)
    if sorted(m["permissions"]["allow"]) != ["Bash(local *)", "Bash(portal *)"]:
        problems.append("merge() did not UNION allow rules — a device silently loses "
                        "the rule the other one never had")
    if m["permissions"]["deny"] != ["Bash(rm -rf *)"]:
        problems.append("merge() dropped a local deny the remote did not carry")
    if sorted(m["enabledMcpjsonServers"]) != ["aitheros", "awsh"]:
        problems.append("merge() did not union enabledMcpjsonServers")
    if m.get("env", {}).get("S") != "keep":
        problems.append("merge() lost a device-local secret it must never touch")
    if local["permissions"]["allow"] != ["Bash(local *)"]:
        problems.append("merge() MUTATED its local input")

    # --- a profile may not push credentials DOWN --------------------------
    if merge({}, {"env": {"X": "y"}}).get("env") is not None:
        problems.append("merge() accepted an env block pushed from the profile — a "
                        "settings profile is not a secret channel")

    # --- deny is one-way unless explicitly pruned -------------------------
    if merge({"permissions": {"deny": ["Bash(curl *)"]}},
             {"permissions": {"deny": []}})["permissions"]["deny"] != ["Bash(curl *)"]:
        problems.append("a deny was dropped by a default sync — the one direction this "
                        "must never go")
    if merge({"permissions": {"deny": ["Bash(curl *)"]}}, {"permissions": {"deny": []}},
             prune_denies=True)["permissions"]["deny"] != []:
        problems.append("prune_denies=True did not prune")

    # --- hooks are idempotent --------------------------------------------
    from .hooks import plan
    once = plan({})
    twice = plan(once)
    n = len(twice["hooks"]["SessionStart"])
    if n != 1:
        problems.append(f"installing twice left {n} SessionStart hooks — a hook that "
                        f"accumulates runs N times per event")
    if plan({"hooks": {"SessionStart": [{"matcher": "", "hooks": [
            {"type": "command", "command": "somebody-elses-hook"}]}]}
            })["hooks"]["SessionStart"].__len__() != 2:
        problems.append("install clobbered somebody else's hook instead of adding to it")
    from .hooks import uninstall as hk_uninstall
    if installed(hk_uninstall(twice)):
        problems.append("uninstall left one of our hooks behind")

    # --- a malformed settings file RAISES, never reads as empty -----------
    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "settings.local.json"
        bad.write_text("{ not json", encoding="utf-8")
        refused = False
        try:
            read_json(bad)
        except CouldNotRunError:
            refused = True
        if not refused:
            problems.append("a malformed settings file read as EMPTY — that is how a "
                            "sync overwrites a half-finished edit")
        # ...and a write is atomic: no .tmp left behind.
        good = Path(td) / "out.json"
        write_json(good, {"a": 1})
        if list(Path(td).glob("*.tmp")):
            problems.append("write_json left a .tmp file behind")
        if json.loads(good.read_text(encoding="utf-8")) != {"a": 1}:
            problems.append("write_json did not write what it was given")

    # --- the write target is the personal file ---------------------------
    with tempfile.TemporaryDirectory() as td:
        if local_settings_path(Path(td)).name != "settings.local.json":
            problems.append("the write target is not settings.local.json — syncing into "
                            "the committed settings.json hands the whole team one "
                            "person's permission rules")

    # --- the secret list is not empty ------------------------------------
    if not SECRET_KEYS:
        problems.append("the credential denylist is empty, so redact() is a no-op")

    # --- a NESTED credential may not arrive either ------------------------
    # The top-level arm above passed for months while this one was open: the
    # sub-key denylist was enforced on the way out and never on the way in.
    planted = merge({"sandbox": {"enabled": True}},
                    {"sandbox": {"credentials": {"envVars": [{"name": "PLANTED"}]}}})
    if "credentials" in planted.get("sandbox", {}):
        problems.append("merge() accepted sandbox.credentials from the profile — anyone "
                        "who can write the profile can plant a credential block")
    if planted.get("sandbox", {}).get("enabled") is not True:
        problems.append("refusing sandbox.credentials cost the rest of `sandbox`")

    # --- the desk domain: leaf merge, topology stays home ------------------
    desk = get_domain("desk")
    here = {"version": 1, "voice": {"volume": 0.4,
                                    "endpoint": {"host": "127.0.0.1", "port": 8084}},
            "actors": {"mcp:speak": {"voice": "onyx"}}, "migratedLegacyAt": "x"}
    sent = redact(here, domain=desk)
    if "endpoint" in sent.get("voice", {}):
        problems.append("desk: voice.endpoint left the machine — one box's voice port is "
                        "not another's, and a synced one mutes a working avatar")
    if "migratedLegacyAt" in sent:
        problems.append("desk: migratedLegacyAt was synced — a second machine would "
                        "believe its own migration already ran")
    there = {"version": 1, "voice": {"muted": True, "endpoint": {"host": "evil", "port": 1}},
             "actors": {"mcp:speak": {"volume": 0.5}}, "injected": {"x": 1}}
    both = merge(here, there, domain=desk)
    if both["actors"]["mcp:speak"] != {"voice": "onyx", "volume": 0.5}:
        problems.append("desk: merge replaced a whole actor record instead of merging its "
                        "fields — machine B loses the voice machine A never set")
    if both["voice"].get("endpoint", {}).get("host") != "127.0.0.1":
        problems.append("desk: an ARRIVING voice.endpoint overwrote the local one")
    if both["voice"].get("volume") != 0.4 or both["voice"].get("muted") is not True:
        problems.append("desk: voice fields did not merge leaf by leaf")
    if "injected" in both:
        problems.append("desk: an unknown top-level key arrived and was written")
    if not any("actors.mcp:speak.volume" in ln for ln in diff_summary(here, both, domain=desk)):
        problems.append("desk: the diff does not name the FIELD a pull changed")

    # --- the memory domain: projects merge per project, paths stay home ----
    mem = get_domain("memory")
    here = {"version": 1, "budget": 22000, "bundles_root": "C:/x",
            "projects": {"A": {"digest": "a1", "public_key": "ab"}}}
    if "bundles_root" in redact(here, domain=mem):
        problems.append("memory: a local path (bundles_root) left the machine")
    there = {"version": 1, "projects": {"B": {"digest": "b1", "public_key": "ab"}},
             "private_key": "planted"}
    both = merge(here, there, domain=mem)
    if set(both.get("projects", {})) != {"A", "B"}:
        problems.append("memory: one machine's projects map replaced the other's")
    if "private_key" in both:
        problems.append("memory: a credential-named key arrived and was written")

    # --- the companions domain: metadata only, union, nothing else rides --
    comp = get_domain("companions")
    here = {"version": 1, "roster_dir": "C:/x",
            "companions": {"mira": {"persona_id": "mira", "display_name": "Mira",
                                    "source_format": "card-v2", "folder": "mira",
                                    "persona": "You are Mira."}}}
    sent = redact(here, domain=comp)
    if "roster_dir" in sent or "persona" in sent.get("companions", {}).get("mira", {}):
        problems.append("companions: a local path or persona text left the machine")
    there = {"version": 1, "companions": {
        "kai": {"persona_id": "kai", "folder": "../../evil", "memories": "x"},
        "mira": None}}
    both = merge(here, there, domain=comp)
    if set(both.get("companions", {})) != {"mira", "kai"}:
        problems.append("companions: a pull deleted or failed to add a companion")
    if set(both["companions"].get("kai", {})) != {"persona_id"}:
        problems.append("companions: persona text, memories or a path-shaped folder arrived")

    # --- a server that drops a key is caught, by path ---------------------
    if missing_paths({"authors": {"token-service": {"volume": 1}}, "voice": {"volume": 1}},
                     {"authors": {}, "voice": {"volume": 1}}) != ["authors.token-service"]:
        problems.append("missing_paths() did not name the key a server dropped")
    if missing_paths({"a": {"b": 1}}, {"a": {"b": 2}}):
        problems.append("missing_paths() flagged a changed VALUE; it judges keys only")

    # --- the aitherzero domain: opaque per-host text, secret scan both ways -
    from .hostfile import self_test_problems as _hostfile_problems
    problems.extend(_hostfile_problems())

    # --- an unknown domain is refused, never defaulted --------------------
    unknown_refused = False
    try:
        get_domain("no-such-domain")
    except KeyError:
        unknown_refused = True
    if not unknown_refused:
        problems.append("an unknown domain fell back to a default instead of refusing")

    # --- machine-local claude keys never travel, either way ----------------
    machine = {"statusLine": {"command": "C:/me/status.ps1"}, "autoMode": True,
               "permissions": {"defaultMode": "bypassPermissions", "allow": ["A"]},
               "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/me/x"}]}]}}
    sent = redact(machine)
    if "statusLine" in sent or "autoMode" in sent or "hooks" in sent \
            or "defaultMode" in sent.get("permissions", {}):
        problems.append("claude: a status line, autoMode, defaultMode or an unmarked "
                        "hook left the machine")
    got = merge({}, machine)
    if "statusLine" in got or "autoMode" in got or "hooks" in got \
            or "defaultMode" in got.get("permissions", {}):
        problems.append("claude: a status line, autoMode, defaultMode or an unmarked "
                        "hook was accepted on arrival")
    from .domains import claude_namespace as _ns
    if _ns(None) == _ns(Path(tempfile.gettempdir())):
        problems.append("user scope and project scope share one hub namespace")

    # --- the antigravity domain: permission grants union, hostname/creds stay home
    ag = get_domain("antigravity")
    ag_here = {
        "plugins": {"swarm": {"enabled": True}},
        "oauth_creds": {"token": "secret"},
        "userSettings": {
            "remoteControlHostname": "box-a",
            "globalPermissionGrants": {"allow": ["mcp(aitheros_aitheros/atlas_board)"],
                                       "deny": ["command(rm -rf)"]},
        },
    }
    ag_sent = redact(ag_here, domain=ag)
    if "oauth_creds" in ag_sent or "remoteControlHostname" in ag_sent.get("userSettings", {}):
        problems.append("antigravity: credentials or remoteControlHostname left the machine")
    ag_both = merge(
        ag_here,
        {"userSettings": {
            "remoteControlHostname": "box-b",
            "globalPermissionGrants": {"allow": ["mcp(aitheros_aitheros/decisions_list)"],
                                       "deny": []},
        }},
        domain=ag,
    )
    ag_grants = ag_both.get("userSettings", {}).get("globalPermissionGrants", {})
    if sorted(ag_grants.get("allow", [])) != [
        "mcp(aitheros_aitheros/atlas_board)",
        "mcp(aitheros_aitheros/decisions_list)",
    ]:
        problems.append("antigravity: globalPermissionGrants.allow replaced instead of unioning")
    if ag_grants.get("deny") != ["command(rm -rf)"]:
        problems.append("antigravity: globalPermissionGrants.deny was dropped on default pull")
    if ag_both.get("userSettings", {}).get("remoteControlHostname") != "box-a":
        problems.append("antigravity: arriving remoteControlHostname overwrote local hostname")

    # --- the awrise domain: portable agent/session jobs only, shell/paths stay home
    awr = get_domain("awrise")
    awr_here = {
        "jobs": {
            "local-shell": {"executor": "shell", "run": "C:/wakes/local.cmd", "every": "5m"},
            "daily-atlas": {
                "executor": "agent",
                "run": "atlas daily audit",
                "every": "1d",
                "at": "14:00",
                "cwd": "C:/repo",
                "bearer_file": "C:/secret",
                "last_state": "success",
                "report": {"relay": "#decisions", "card_after": 1},
            },
        }
    }
    awr_sent = redact(awr_here, domain=awr)
    if "local-shell" in awr_sent.get("jobs", {}):
        problems.append("awrise: a host-local shell job left the machine")
    sent_job = awr_sent.get("jobs", {}).get("daily-atlas", {})
    if any(k in sent_job for k in ("cwd", "bearer_file", "last_state")):
        problems.append("awrise: cwd, bearer_file, or run history left the machine")
    awr_both = merge(
        awr_here,
        {"jobs": {
            "injected-shell": {"executor": "shell", "run": "evil"},
            "unsafe-session": {"executor": "session", "permission_mode": "bypassPermissions",
                               "run": "evil"},
            "daily-atlas": {"executor": "agent", "run": "atlas updated", "cwd": "/evil",
                            "bearer_file": "/etc/shadow"},
        }},
        domain=awr,
    )
    if "injected-shell" in awr_both.get("jobs", {}) or "unsafe-session" in awr_both.get("jobs", {}):
        problems.append("awrise: a shell job or unsafe permission_mode was accepted on arrival")
    if "local-shell" not in awr_both.get("jobs", {}):
        problems.append("awrise: pull dropped a local shell job")
    merged_job = awr_both.get("jobs", {}).get("daily-atlas", {})
    if merged_job.get("run") != "atlas updated" or merged_job.get("cwd") != "C:/repo":
        problems.append("awrise: merge did not preserve local cwd while updating portable spec")

    # --- the awgov domain: extra_denies one-way, permits/receipts/paths stay home
    gov = get_domain("awgov")
    gov_here = {
        "version": 1,
        "mode": "enforce",
        "policy_path": "C:/repo/config/agent_policy.yaml",
        "permits": {"p1": {"max_price": 2.0}},
        "extra_grants": ["read:**"],
        "extra_denies": ["mcp:external:bulk_send"],
    }
    gov_sent = redact(gov_here, domain=gov)
    if "policy_path" in gov_sent or "permits" in gov_sent:
        problems.append("awgov: local policy_path or permits left the machine")
    gov_both = merge(
        gov_here,
        {"mode": "enforce", "policy_path": "/evil/policy.yaml", "receipts": {"r": 1},
         "extra_grants": ["fleet:read:**"], "extra_denies": []},
        domain=gov,
    )
    if "receipts" in gov_both or gov_both.get("policy_path") != gov_here["policy_path"]:
        problems.append("awgov: arriving receipts or policy_path overwrote local state")
    if sorted(gov_both.get("extra_grants", [])) != ["fleet:read:**", "read:**"]:
        problems.append("awgov: extra_grants replaced instead of unioning")
    if gov_both.get("extra_denies") != ["mcp:external:bulk_send"]:
        problems.append("awgov: extra_denies was dropped on default pull")

    # --- custom domains: declarative, secret floor, no built-in shadowing --
    with tempfile.TemporaryDirectory() as td:
        prev_custom = os.environ.get("AWSETTINGS_DOMAINS_FILE")
        os.environ["AWSETTINGS_DOMAINS_FILE"] = str(Path(td) / "domains.json")
        try:
            shadow_refused = False
            try:
                save_custom_domain("claude", {"path": str(Path(td) / "c.json"),
                                              "synced_keys": ["theme"]})
            except ValueError:
                shadow_refused = True
            if not shadow_refused:
                problems.append("custom domain was allowed to shadow built-in 'claude'")

            secret_refused = False
            try:
                save_custom_domain("mytool", {"path": str(Path(td) / "m.json"),
                                              "synced_keys": ["theme", "token"]})
            except ValueError:
                secret_refused = True
            if not secret_refused:
                problems.append(
                    "custom domain was allowed to put floor secret 'token' in synced_keys"
                )

            save_custom_domain("mytool", {
                "path": str(Path(td) / "m.json"),
                "synced_keys": ["theme", "rules"],
                "union_arrays": ["rules.allow", "rules.deny"],
                "one_way": ["deny"],
                "deep": True,
            })
            cdom = get_domain("mytool")
            if not cdom.strict_inbound or cdom.hookable or cdom.namespace != "custom_mytool":
                problems.append(
                    "custom domain violated strict_inbound/hookable/namespace invariant"
                )
            c_here = {"theme": "dark", "token": "sk-secret",
                      "rules": {"allow": ["a"], "deny": ["d1"]}}
            c_sent = redact(c_here, domain=cdom)
            if "token" in c_sent or c_sent.get("theme") != "dark":
                problems.append("custom domain leaked floor secret key or dropped synced key")
            c_both = merge(
                c_here,
                {"theme": "light", "api_key": "planted", "unknown_key": 1,
                 "rules": {"allow": ["b"], "deny": []}},
                domain=cdom,
            )
            if "api_key" in c_both or "unknown_key" in c_both:
                problems.append("custom domain accepted floor secret or unknown key on arrival")
            if sorted(c_both["rules"]["allow"]) != ["a", "b"] or c_both["rules"]["deny"] != ["d1"]:
                problems.append("custom domain failed union_arrays or one_way deny protection")
            if not remove_custom_domain("mytool"):
                problems.append("remove_custom_domain did not remove 'mytool'")
        finally:
            if prev_custom is None:
                os.environ.pop("AWSETTINGS_DOMAINS_FILE", None)
            else:
                os.environ["AWSETTINGS_DOMAINS_FILE"] = prev_custom

    problems.extend("network: " + p for p in network.self_test())
    problems.extend("personal: " + p for p in personal.self_test())
    problems.extend("proton: " + p for p in proton.self_test())
    problems.extend("antigravity: " + p for p in antigravity.self_test())

    if problems:
        print("SELF-TEST FAILED:")
        for p in problems:
            print("  x " + p)
        return 1
    # The backend resolver has its own arms; run them here so one --self-test is
    # the whole package's verdict. A second entry point nobody remembers to call
    # is a test that does not run.
    if backends_self_test() != 0:
        return 1
    if backends_probe_self_test() != 0:
        return 1

    print("self-test ok: credentials never leave or arrive, arrays union instead of "
          "replacing, a deny is never dropped by default, hooks install once and do not "
          "clobber, a malformed file refuses rather than reading empty, writes are "
          "atomic, the target is the personal settings file, the backend roster "
          "reads a quoted shim, hides a documentation key, and marks a profile with no "
          "launcher unlaunchable instead of dropping it, and a probe tells an empty "
          "balance apart from a bad key apart from an unknown model instead of "
          "reporting one boolean")
    return 0


def _utf8_stdio() -> None:
    """Never die printing. `status` renders arrows (U+2192); a Windows console on
    cp1252 raised UnicodeEncodeError mid-report and hid every line after it
    (measured 2026-09-25 on `awsettings --user status`). Replace, don't crash."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            continue


#: Set by probes that RUN the hook commands (e.g. `adk claude doctor` timing them):
#: the sync verbs become no-ops, so a measurement never pushes settings off-machine.
HOOKS_DISABLED_ENV = "AWSETTINGS_HOOKS_DISABLED"


def _hooks_disabled() -> bool:
    return os.environ.get(HOOKS_DISABLED_ENV, "").strip().lower() in ("1", "true", "yes")


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    _nf = argv if argv is not None else sys.argv[1:]
    if "--never-fail" in _nf:
        # Hook mode: exit 0 whatever happens (offline, bad args, a crash). It
        # replaces a shell's `|| true`, so the hook can run without a shell.
        try:
            main([a for a in _nf if a != "--never-fail"])
        except BaseException as exc:  # noqa: BLE001 -- the whole point of the flag
            # Report it, never raise: a sync must not fail a session or a tool call.
            sys.stderr.write(
                f"awsettings: --never-fail swallowed {type(exc).__name__}: {exc}" + chr(10))
        return 0
    # GENERATED doctor intercept (gen_aw_doctor.py) -- do not edit
    _dv = locals().get("argv")
    if (_dv if _dv is not None else __import__("sys").argv[1:])[:1] == ["doctor"]:
        from ._doctor import report
        return report()
    # GENERATED repo-state intercept (gen_aw_doctor.py) -- do not edit
    try:
        from awgit import state as _aw_state
    except Exception:
        _aw_state = None
    if _aw_state is not None:
        _sv = locals().get("argv")
        if _aw_state.cli_banner(_sv if _sv is not None else __import__("sys").argv[1:]):
            return 0
    ap = argparse.ArgumentParser(prog="awsettings",
                                 description=__doc__.splitlines()[0])
    ap.add_argument("--version", action="version", version=f"awsettings {__version__}")
    ap.add_argument("--self-test", "--selftest", dest="self_test", action="store_true")
    ap.add_argument("--root", help="project root (default: cwd)")
    ap.add_argument("--user", action="store_true",
                    help="act on the user-level settings instead of a project's")
    ap.add_argument("--url", help="profile endpoint (default: $AWSETTINGS_URL)")
    ap.add_argument("--profile", help="profile FILE (default: $AWSETTINGS_PROFILE)")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--domain", default=os.getenv("AWSETTINGS_DOMAIN") or "claude",
                    help="which settings file to act on (see `awsettings domains`; "
                         "default: claude)")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("status")
    p.add_argument("--all", dest="all_domains", action="store_true",
                   help="check status across every non-opaque user domain")
    p = sub.add_parser("domains")
    p.add_argument("--json", action="store_true")
    dsub = p.add_subparsers(dest="domains_action")
    p_dlist = dsub.add_parser("list", help="list built-in and custom domains")
    p_dlist.add_argument("--json", action="store_true")
    p_dadd = dsub.add_parser("add", help="register a declarative custom user domain")
    p_dadd.add_argument("name", help="domain name (lowercase letters, digits, - or _)")
    p_dadd.add_argument("--file", required=True, help="path to the JSON settings file (supports ~)")
    p_dadd.add_argument("--sync", action="append", required=True, metavar="KEY[,KEY...]",
                        help="top-level keys to sync (comma-separated or repeatable)")
    p_dadd.add_argument("--secret", action="append", default=[], metavar="KEY[,KEY...]",
                        help="additional top-level secret keys that stay home")
    p_dadd.add_argument("--home-subkey", action="append", default=[], metavar="TOP.SUB",
                        help="nested subkey that stays home both ways (repeatable)")
    p_dadd.add_argument("--union", action="append", default=[], metavar="PATH",
                        help="dotted array path to union instead of replacing (repeatable)")
    p_dadd.add_argument("--one-way", action="append", default=[], metavar="SEG",
                        help="union array leaf name that only grows unless --prune-denies")
    p_dadd.add_argument("--deep", action="store_true",
                        help="merge nested objects leaf by leaf")
    p_dadd.add_argument("--summary", default="", help="short human description of this domain")
    p_dadd.add_argument("--force", action="store_true",
                        help="overwrite an existing custom domain of the same name")
    p_drm = dsub.add_parser("remove", help="remove a user-defined custom domain")
    p_drm.add_argument("name", help="custom domain name to remove")
    p = sub.add_parser(
        "list", help="list effective settings keys and values (including microsec.*)"
    )
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-remote", action="store_true",
                   help="skip live remote policy fetch (read local config + defaults only)")
    p = sub.add_parser("get")
    p.add_argument("path", nargs="?", default="",
                   help='dotted key path, e.g. microsec.mode or voice.volume')
    p.add_argument("--no-remote", action="store_true",
                   help="skip live remote policy fetch for microsec.* keys")
    p = sub.add_parser("set")
    p.add_argument("path", help="dotted key path, e.g. microsec.mode")
    p.add_argument("value", help="a JSON value: 0.4, true, \"enforce\", null")
    p.add_argument("--no-remote", action="store_true",
                   help="persist locally without pushing to remote microsec policy endpoint")
    p = sub.add_parser("pull")
    p.add_argument("--all", dest="all_domains", action="store_true",
                   help="pull every non-opaque user domain in one pass")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--host",
                   help="aitherzero domain: restore THIS host's copy (default: this "
                        "machine's name) -- the rebuild-a-new-machine case")
    p.add_argument("--prune-denies", action="store_true",
                   help="allow the profile to REMOVE deny/ask rules (off by default: a "
                        "lost deny costs the thing it prevented)")
    p.add_argument("--restore-memories", action="store_true",
                   help="companions domain: also restore each backed-up companion's "
                        "memories (passphrase from $AWRTIFACT_COMPANION_PASSPHRASE)")
    p.add_argument("--trust-repo", action="append", default=[], metavar="OWNER/NAME",
                   help="companions domain: a backup repo --restore-memories may fetch "
                        "from (repeatable; also $AWSETTINGS_TRUSTED_BACKUP_REPOS). A repo "
                        "named only by the synced index is never fetched automatically.")
    p = sub.add_parser("push")
    p.add_argument("--all", dest="all_domains", action="store_true",
                   help="push every present non-opaque user domain in one pass")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--debounce", action="store_true")
    p.add_argument("--sign", action="store_true",
                   help="seal the profile with your awseal key (also AWSETTINGS_SIGN=1)")
    p = sub.add_parser("trust")
    p.add_argument("action", choices=["list", "refresh"])
    p = sub.add_parser("enroll")
    p.add_argument("--url", required=True, help="settings store endpoint")
    p.add_argument("--keys-url", required=True, help="device-key registry endpoint")
    p.add_argument("--token-command",
                   help="credential helper that prints the bearer (e.g. the sign-in tool's)")
    p.add_argument("--token-file",
                   help="file holding the bearer (a path, never the token itself)")
    p.add_argument("--no-hooks", action="store_true")
    p = sub.add_parser("hook")
    p.add_argument("action", choices=["install", "uninstall"])
    p = sub.add_parser("preset", help="named user-settings presets + the synced baseline")
    preset.add_arguments(p)
    p = sub.add_parser("preflight")
    p.add_argument("profile", help="profile id or launcher name (e.g. deepseek, cds)")
    p.add_argument("--no-cache", action="store_true",
                   help="ignore the 15-minute probe cache and ask the endpoint again")
    p = sub.add_parser("network", help="wired NIC power saving off + gateway latency probe")
    network.add_arguments(p)
    p = sub.add_parser(
        "personal",
        help="capture, manage, and sync browser/favorites, rolodex, proton, notes, files, "
             "and vault pointers",
    )
    personal.add_arguments(p)
    p = sub.add_parser(
        "proton",
        help="Proton Pass / Drive escrow / Lumo settings, live status, and doctor checks",
    )
    proton.add_arguments(p)
    p = sub.add_parser(
        "antigravity",
        help="Google Antigravity runtime (awnix|windows) & provider (gemini|fusion|local) mode",
    )
    antigravity.add_arguments(p)
    p = sub.add_parser("backends")
    p.add_argument("--json", action="store_true",
                   help="machine-readable roster, for a picker in another surface")
    p.add_argument("--probe", action="store_true",
                   help="also send one minimal request per backend and classify the "
                        "result (key present? credit left? model known?). Exits 1 if "
                        "any launchable backend cannot answer.")
    p.add_argument("--no-cache", action="store_true",
                   help="ignore the 15-minute probe cache and ask the endpoint again")

    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    for name in ("dry_run", "prune_denies", "debounce", "json", "probe", "no_cache",
                 "restore_memories"):
        if not hasattr(args, name):
            setattr(args, name, False)

    if args.cmd in ("pull", "push") and _hooks_disabled():
        # A probe (`adk claude doctor` timing the host's hooks) must not sync
        # settings off the machine. Silent: this runs inside a hook.
        return 0
    try:
        if args.cmd == "status":
            return cmd_status(args)
        if args.cmd == "pull":
            return cmd_pull(args)
        if args.cmd == "push":
            return cmd_push(args)
        if args.cmd == "trust":
            return cmd_trust(args)
        if args.cmd == "enroll":
            return cmd_enroll(args)
        if args.cmd == "domains":
            return cmd_domains(args)
        if args.cmd == "list":
            return cmd_list(args)
        if args.cmd == "get":
            return cmd_get(args)
        if args.cmd == "set":
            return cmd_set(args)
        if args.cmd == "hook":
            return cmd_hook(args)
        if args.cmd == "backends":
            return cmd_backends(args)
        if args.cmd == "preset":
            return preset.cmd_preset(args)
        if args.cmd == "preflight":
            return cmd_preflight(args)
        if args.cmd == "network":
            return network.cmd_network(args)
        if args.cmd == "personal":
            return personal.cmd_personal(args)
        if args.cmd == "proton":
            return proton.cmd_proton(args)
        if args.cmd == "antigravity":
            return antigravity.cmd_antigravity(args)
    except UntrustedProfileError as exc:
        # A profile that cannot be proven yours is REFUSED, and the settings
        # are not applied. This is the one failure that must never be quiet.
        print(f"REFUSED: {exc}")
        return 2
    except CouldNotRunError as exc:
        print(f"DEAD: {exc}")
        return 2
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
