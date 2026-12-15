# awsettings

<!-- aither-header:start GENERATED from the ecosystem registry. Edits here are overwritten; change the registry instead. -->

**[Docs](https://aitherium.github.io/awsettings/)**  ·  [Source](https://github.com/Aitherium/awsettings)  ·  `pip install awsettings`  ·  [The Aither World](https://aitherium.github.io/)

> **The Aither World** is an operating system for agents — a Linux you can hand to one, the runtimes it works in, and the tools it works with. [awnix](https://github.com/Aitherium/awnix) is the Linux underneath it; **awsettings** is one of its 75 bricks — each installs on its own, runs offline, and needs no account. 22 more are in development and 4 are planned.
>
> **Start here:** Point it at your agent's settings on one machine and have them show up on the next one you open.

<!-- aither-header:end -->

**Your agent's permissions and config, following you to the next machine.**

```bash
pip install awsettings
awsettings hook install     # and never think about it again
```

Your coding agent keeps its permission allowlist, its enabled tool servers and its
hooks in a local file. Open a session on a second machine — a laptop, a shell on a
server, a dev container your phone just spun up — and none of it is there.

So you approve the same action again. By hand. Once per surface. Forever. And the
copies drift apart while every one of them looks perfectly correct.

## What you get

```
$ awsettings status
local:  /home/you/project/.claude/settings.local.json (present)
remote: file:/home/you/.awsettings/profile.json
hooks:  PostToolUse, SessionStart
a pull would apply 2 change(s):
  + permissions.allow: Bash(python tools/deploy.py:*)
  + enabledMcpjsonServers: my-server
```

```
$ awsettings pull
applied 2 change(s) to /home/you/project/.claude/settings.local.json:
  + permissions.allow: Bash(python tools/deploy.py:*)
  + enabledMcpjsonServers: my-server
```

## Three rules it will not break

**Credentials never travel** — and they are dropped by *name*, not by inspecting
the value. A "does this look like a token" heuristic passes every secret that does
not look like one, and that failure is invisible until the secret is already
published. `env`, `apiKeyHelper`, `awsCredentialExport`, `sandbox.credentials` and
their kin stay on the machine they were typed on. `awsettings push --dry-run`
prints exactly what would leave.

**Arrays union; they are never replaced.** Two machines both edit this file. With
replace semantics, machine B silently loses the rule machine A never had — and
neither of them can tell. Every list here merges.

**A deny is one-way.** A sync may *add* a deny or ask rule. It may never drop one.
A lost allow rule costs you a prompt; a lost deny rule costs you the thing the deny
existed to prevent, quietly, on a machine whose owner still believes it is there.
If you genuinely want to remove one everywhere, `--prune-denies` says so out loud.

## It writes the personal file, not the shared one

Only `.claude/settings.local.json` — gitignored, yours. Never the committed
`.claude/settings.json`, because syncing your permission allowlist into a file
your team reviews as policy hands everyone rules they never approved.

## Autonomy is a hook, not a daemon

```bash
awsettings hook install
```

* **SessionStart → pull.** A new machine is stale before its first tool call, so
  that is when it catches up.
* **A settings write → push**, debounced. A rule you approve here is on its way to
  the others before you have finished the thought.

No background process. A daemon is a second thing to keep alive on every surface
this exists to stop hand-maintaining — and when it dies, it dies quietly, which is
the same failure as the drift it was meant to fix. Both hooks end in `|| true`:
a settings sync must never be able to fail a session open, because offline is the
normal state of a laptop and the correct behaviour offline is to carry on.

## Where the profile lives

No account required. The default is a plain JSON file in a folder you already sync
— a git repo, a drive folder, a USB stick:

```bash
export AWSETTINGS_PROFILE=~/Dropbox/awsettings.json
```

Or point it at any endpoint that serves a JSON object on `GET` and merges one on
`PUT`:

```bash
export AWSETTINGS_URL=https://example.com/api/settings/preferences
export AWSETTINGS_TOKEN=...     # environment only — never a command-line flag,
                                # which lands in shell history and the process list
```

**One namespace per scope.** `--user` settings live under `claude_user`; each
project's live under its own `claude_project_<hash>`, keyed by the origin remote
(or the directory name; `AWSETTINGS_PROJECT` overrides). A pull in one repo can
never merge another repo's permission rules.

**Only portable keys travel.** A hook entry travels only when it carries
`"awsettings": true` or `"portable": true`; `statusLine`, `autoMode`,
`permissions.defaultMode`, `skipDangerousModePermissionPrompt`, `sshConfigs`,
`remote`, `voice` and every credential key stay on the machine and are refused on
arrival. They name a local path or one machine's safety posture.

A transport failure is never read as "no settings": both backends raise, and the
CLI exits **2** rather than merging nothing and reporting success.

**A 200 is not "stored".** Some endpoints wrap everything in a `preferences`
object and read only that key; send them a bare body and they merge nothing and
answer OK. The shape is detected, not assumed, and after a push the server's echo
is compared with what was sent. A key the server dropped is named by path and the
push exits **1**:

```
$ awsettings --domain desk push
REFUSED: PUT https://example.com/api/settings/preferences stored the profile but DROPPED 1 key(s).
  dropped: authors.token-service
```

`AWSETTINGS_TOKEN_FILE=~/.config/my-tool/bearer` reads the token from a file some
other tool already rotates. A path is not a credential, so it is safe to export.

### Every enrolled device, configured at sign-in

`adk enroll` gives each device its own signing key, registers the public half on
your device record, and runs `awsettings enroll`, which writes
`~/.awsettings/config.json` (store URL, device-registry URL, token file, sign and
require-seal on) and fetches the device list. A pull then accepts a profile signed
by any of your enrolled devices and refuses every other signer; a device you remove
drops off at the next refresh (`awsettings trust refresh`, or automatically before a
pull once the list is an hour old). `awsettings trust list` shows who is trusted.

### Signed, across machines

A profile carries permissions, so a machine should apply only what you signed.
Sign on the machine you edit on, and verify everywhere else:

```bash
python -c "import awseal; awseal.keygen()"             # once, on the signing machine
export AWSETTINGS_SIGN=1                               # every push is sealed (or: push --sign)

# on every machine that pulls
export AWSETTINGS_PUBLIC_KEY=<python -c "import awseal; print(awseal.public_key_hex())">
export AWSETTINGS_REQUIRE_SEAL=1                       # an unsigned profile is refused
```

The hooks already run `pull` at session start and `push` after edits, so once these
are exported sync needs nothing else. A sealed profile travels as one opaque string
(`{"_sealed": "...", "_seal": "..."}`), because an endpoint that deep-merges its
PUTs keeps old keys and would change the signed bytes. Keys a server adds beside
that string are dropped on pull and never applied. A push with `--sign` and no
usable key exits **1** and sends nothing.

## More than one settings file

The three rules are not about one file; they are about any config edited from more
than one machine. A **domain** says how they apply to a particular file.

```
$ awsettings domains
claude   a coding agent's personal settings.local.json
         /home/you/project/.claude/settings.local.json (present)
         stays home: apiKeyHelper, env, sandbox.credentials, ...
desk     a desktop avatar's cast.json: bodies, voices, volume, presence, models, prompts, vision
         /home/you/.config/Desk/cast.json (present)
         stays home: voice.endpoint
```

`claude` is the default and behaves exactly as it always has. `desk` is a desktop
avatar's cast file, and it is managed as a plain config file from any shell, script
or agent — the app watches the file, so a change lands live:

```bash
awsettings --domain desk set voice.volume 0.4            # the master fader
awsettings --domain desk set 'actors."mcp:speak".volume' 1.5
awsettings --domain desk set voice.muted true            # silent, captions stay on
awsettings --domain desk get voice
awsettings --domain desk push                            # ...and on the next machine:
awsettings --domain desk pull
```

Two things differ from `claude`, each for a reason:

* **Records merge field by field.** Two machines edit different *fields* of the same
  speaker. A one-level merge would let one machine's record replace the other's
  whole — the replace-semantics loss this tool exists to prevent.
* **Its own `sync` section never travels.** It holds a profile path and a bearer-file path
  on one machine. A profile that could deliver one could re-point a machine's sync target —
  and the file its bearer is read from — at a server of its choosing. Never sent, refused on arrival.
* **`voice.endpoint` stays home, in both directions.** It is not a secret; it is a
  fact about one machine's network. Synced to a laptop with nothing on that port, it
  mutes a working avatar with a config that looks correct.

`memory` is a memory lander's `config.json`: its targets, index budget, the Strata
prefix it pushes under, and per project the latest sealed bundle's digest and the
**public** key that sealed it — what a new machine needs to pull that memory back and
refuse a bundle sealed by anyone else. Paths on one machine (bundle root, signing-key
file) are not synced and are refused on arrival; `projects` merges per project.

`aitherzero` is AitherZero's gitignored `config.local.psd1`, kept as opaque text, one
copy per host (`status` lists hosts and push times). A credential-shaped line refuses it,
push and pull; a pull backs the replaced file up under `~/.awsettings/backups/`.
Rebuilding a dead machine:

1. Fresh machine: clone the repo and sign in.
2. `pip install awsettings`
3. `awsettings --domain aitherzero pull --host <old-hostname>`

A merge cannot carry a delete, so un-setting a field everywhere is an explicit
`null`: `awsettings --domain desk set 'actors."mcp:speak".volume' null`.

## The `mods` domain: which model your coding agent's subagent runs on

`~/.aither/mods.json` holds the defaults a coding agent's `aw` subagent uses when the
prompt does not name a route: which harness, which backend, which model. The mod reads
it on every spawn, so a change takes effect on the next one with no restart.

```bash
awsettings --domain mods set aw.harness opencode     # the default harness
awsettings --domain mods set aw.backend kimi-k3      # a backend profile, where one binds
awsettings --domain mods get aw
awsettings --domain mods push                        # ...and on the next machine:
awsettings --domain mods pull
```

`aw.daemon` stays home in both directions, for the same reason a voice endpoint does:
where a daemon listens is a fact about one machine. An unknown top-level key is refused
on arrival — this file steers what a coding agent runs, so nothing a pull brings in may
be a key the mod would not have written itself.

## The `network` domain: a wired link that does not nap

A wired desktop pinging its own router at tens of milliseconds, with zero NIC errors, is
usually NIC power saving (Energy-Efficient Ethernet, Green Ethernet and the vendor
extras). `~/.aither/network.json` holds the intent -- `wired_power_saving: off` is the
default even with no file -- and two verbs enforce it on THIS machine:

```bash
awsettings network check     # 0 ok, 1 drift (a switch on, or avg gateway ping > 5 ms), 2 could not judge
awsettings network apply     # switches off on physical wired NICs; one UAC / sudo prompt
awsettings --domain network push   # the intent follows you; per-adapter overrides stay home
```

`check` also flags Wi-Fi up on the same subnet as an up wired link (`apply` disables
that Wi-Fi adapter while the wired link is up; opt out with `wifi_when_wired: keep`),
and, for each direct mesh (Tailscale) peer on the LAN, an overlay round trip more than
5 ms over the raw LAN one, plus a local mesh client older than its peers'.

Power-saving switches are touched on physical wired adapters only -- never Wi-Fi,
Bluetooth, VPN or a virtual switch -- and only toward "disabled". On Windows `apply` elevates once with
`Start-Process -Verb RunAs` (no `sudo` needed) and judges by re-reading the adapters; on
Linux it is one `sudo ethtool --set-eee <if> eee off`. Each touched NIC restarts once.

## Presets: a whole Claude Code setup in one command

```bash
awsettings preset list
awsettings preset show aitherium-claude
awsettings preset apply aitherium-claude --dry-run   # print the diff, write nothing
awsettings preset apply aitherium-claude --push      # apply, then `awsettings --user push`
awsettings preset pull                               # on the next machine: `--user pull`
```

A preset merges the portable keys of `~/.claude/settings.json` (voice, language,
fallbackModel, notifications, footer links, spinner tips, output style, plugins and
their marketplace) and a binding into `~/.claude/keybindings.json`. It never replaces a
value you already set (`--force` does), backs the file up first, and prints the diff.
`autoMode`, `hooks`, `env`, `permissions` and credential helpers are never written: a
preset naming one is refused whole, exit 1. The preset keys (all but `voice`) ride
the ordinary user-level sync, the `claude_user` namespace, so applying and pushing on
one machine makes them the baseline for the rest; a marketplace sourced from a local
directory never leaves the machine.

Plugins are code (they bring hooks), so a pull treats them like hooks. An arriving
`extraKnownMarketplaces` is refused unless the blob carried a seal that verified
(`push --sign`, `require_seal`). An arriving `enabledPlugins` may always switch a plugin
OFF, but may switch one ON only when its marketplace is already known here: in this
machine's settings, in its plugin registry (`plugins/known_marketplaces.json`), or
delivered by that same sealed blob. Credentials in a marketplace URL
(`https://user:token@host/...`) are stripped both on the way out and on arrival. Every
`--user` path honours `CLAUDE_CONFIG_DIR`, as Claude Code does.

## Exit codes

| code | meaning |
|---|---|
| 0 | did the thing (or there was nothing to do — it says which) |
| 1 | a rule refused it |
| 2 | could not judge: profile unreachable, or a settings file would not parse |

## Prove it before you trust it

```bash
awsettings --self-test
```

Runs offline. Asserts that credentials neither leave nor arrive, that arrays union
instead of replacing, that a deny is never dropped by default, that installing the
hooks twice leaves one hook and does not clobber somebody else's, that a malformed
settings file refuses rather than reading as empty, and that writes are atomic.

## Licence

Apache-2.0.

<!-- aither-ecosystem:start GENERATED from the ecosystem registry. Edits here are overwritten; change the registry instead. -->

## The aw family

Standalone tools that share one idea: **replace something you would otherwise have to _trust_ with something you can _check_.**

Each installs on its own, works offline, and needs no account.

| | instead of trusting | you check |
|---|---|---|
| [awdk](https://github.com/Aitherium/awdk) | a framework's idea of how your agents should run | one loop you can read, pointed at a backend you already pay for |
| [awskills](https://github.com/Aitherium/awskills) | that an agent knows your procedure | the procedure written down, versioned, and loadable by any agent |
| [awpack](https://github.com/Aitherium/awpack) | that the pack you want shipped inside somebody's SDK, under whatever licence that SDK happens to carry | the pack as its own versioned artifact, with its own licence, that any agent runtime can install |
| [awm](https://github.com/Aitherium/awm) | that memory stayed in its lane | tenant:user:project scopes, so a write cannot cross a boundary |
| [awdesk](https://github.com/Aitherium/awdesk) | that the agent is somewhere behind a browser tab | a tray icon, a face on your desktop, and the decision card that pops when it needs you |
| [awnode](https://github.com/Aitherium/awnode) | a vendor's cloud with every prompt | a local gateway routing to backends you chose |
| [awgraph](https://github.com/Aitherium/awgraph) | that grep found everything | an AST + tree-sitter call graph an agent can traverse |
| [awgit](https://github.com/Aitherium/awgit) | that no one else is editing this file | a lease, refused at commit time if you do not hold it |
| [awdelphi](https://github.com/Aitherium/awdelphi) | one agent's confident take on a decision | the round trace, the anonymity, and who dissents |
| [awclassify](https://github.com/Aitherium/awclassify) | a filename, a folder, or whoever last touched it | doc_type, visibility, audience and topics, with the evidence lines that decided each |
| [awdecide](https://github.com/Aitherium/awdecide) | a hosted classifier's probability that never learns whether it was right | the decision, its probability, and the calibration curve from your own resolved outcomes |
| [awtoll](https://github.com/Aitherium/awtoll) | that your tooling is saving you context | the measured token cost of each tool call, and what the alternative cost |
| [awseal](https://github.com/Aitherium/awseal) | that the artifact came from who you think | an Ed25519 seal — the key that verifies is not the key that forges |
| [awshare](https://github.com/Aitherium/awshare) | that the download is intact | content-addressed bundles, verified on fetch |
| [awspace](https://github.com/Aitherium/awspace) | a hosted platform to own your org card and Space runtime | a P-256 signed space.json served straight from your own GitHub Pages repo |
| [awsuite](https://github.com/Aitherium/awsuite) | that an agent holding your mailbox will not send on its own | every send, draft, upload and create returns a dry-run until confirm is true |
| [awpermit](https://github.com/Aitherium/awpermit) | that an admitted agent will only do what its owner meant | an Ed25519 permit naming the agent, the principal, the door, the actions and the cap |
| [awnest](https://github.com/Aitherium/awnest) | that there is a person on the other end | a verdict with evidence, where "we could not tell" is not "yes" |
| [awrena](https://github.com/Aitherium/awrena) | a leaderboard someone can edit, and votes nobody counted | a scored duel with both answers kept, and a result bound to them |
| [awnboard](https://github.com/Aitherium/awnboard) | a share link anyone who sees it can use | an invitation addressed to one person, for one gate, revocable |
| [awnix](https://github.com/Aitherium/awnix) | that the box is what you left it as | an immutable image you built, with atomic rollback |
| [awrecover](https://github.com/Aitherium/awrecover) | that the restore worked | a restore that fully lands or does not land at all |
| [awstorage](https://github.com/Aitherium/awstorage) | a du you ran last month, and a peers file that says 3 TB free | an inventory snapshot per node with a diff since the last one, and each tree classified re-fetchable or not |
| [awrelay](https://github.com/Aitherium/awrelay) | a SaaS in the middle of your agents | findings, alerts and coordination over your own transport |
| [awask](https://github.com/Aitherium/awask) | that anyone read the paragraph where you asked | the ask itself, with a button that steers the session that raised it |
| [awmail](https://github.com/Aitherium/awmail) | a mailbox somebody else can read | mail your agents send and receive over your own server |
| [awdiscord](https://github.com/Aitherium/awdiscord) | a self-bot on someone's account, or a bot that acts without asking | slash commands, rate limits, and approval buttons only your operators can press |
| [awswarm](https://github.com/Aitherium/awswarm) | that a model either fits your GPU or it doesn't run at all | a placement plan and an acquisition-probability estimate before you spend on a run |
| [awfind](https://github.com/Aitherium/awfind) | one vendor's idea of the web | results from whichever providers you configured |
| [awbrowse](https://github.com/Aitherium/awbrowse) | that the page said what you were told | the render, the DOM and the requests it made |
| [awvoice](https://github.com/Aitherium/awvoice) | that a cloud vendor may hold your audio | a transcript and a wav from a service you host |
| [awvision](https://github.com/Aitherium/awvision) | a filename and a caption somebody wrote | what a model actually reports about the pixels |
| [awscreen](https://github.com/Aitherium/awscreen) | a selector that was true when the page was written | the elements actually rendered, by what they look like |
| [awbeads](https://github.com/Aitherium/awbeads) | that a layout your users built survives the next deploy | the arrangement as data you can read back, diff, and hand to another surface |
| [awsprite](https://github.com/Aitherium/awsprite) | a chatbot with a face that resets every session | a knowledge base you can list, edit, and watch shape what it becomes |
| [awbonsai](https://github.com/Aitherium/awbonsai) | that inference always means a request left the machine | a WebGPU model answering on the tab's own GPU, with a consent record logged before it ever loaded |
| [awasp](https://github.com/Aitherium/awasp) | that a loader which works on a laptop will work on a phone | the peak bytes in flight, and a refusal issued before the first range GET |
| [gawbbonet](https://github.com/Aitherium/gawbbonet) | the model to keep a 300-message campaign coherent by itself | campaign facts recalled from scoped memory you can list and edit |
| [aitherkvcache](https://github.com/Aitherium/aitherkvcache) | a vendor's quantisation defaults | sub-byte KV cache kernels you can benchmark yourself |
| [awrtifact](https://github.com/Aitherium/awrtifact) | a hand-rolled split script and a hand-edited worker manifest | byte-verified parts in a release, served with Range + CORS, sizes asserted by a live gate |
| [AitherZero](https://github.com/Aitherium/AitherZero) | a pile of scripts nobody has numbered | numbered, discoverable automation with declarative playbooks |
| [awcopilot](https://github.com/Aitherium/awcopilot) | what a page tells your browser to do | a federated search and desktop bridge you host |
| [awreason](https://github.com/Aitherium/awreason) | a confident paragraph | the phases it went through, and every tool call it made to get there |
| [awrecurse](https://github.com/Aitherium/awrecurse) | that everything you pasted in was actually read | which slices it opened, and what it concluded from each |
| [awprism](https://github.com/Aitherium/awprism) | the first explanation that fits | the ranked alternatives, and the observation that separates them |
| [awrepl](https://github.com/Aitherium/awrepl) | what the agent believes the value is | the value, printed from the live session |
| [awreport](https://github.com/Aitherium/awreport) | that the report you pasted carried no token in it | a redacted report, and the duplicate it merged into instead of filing twice |
| [awresearch](https://github.com/Aitherium/awresearch) | a summary of pages nobody opened | every claim against the source it came from |
| [awfocus](https://github.com/Aitherium/awfocus) | twelve terminal tabs and a bad memory | one command that names every session, finds any transcript, and opens or steers the one you want |
| [awgym](https://github.com/Aitherium/awgym) | that a world model learned anything from the games it saw | transitions captured from real play, fed back, and the retrodiction score falling on grids it never saw |
| [awpredict](https://github.com/Aitherium/awpredict) | a model because it trained without erroring | its prediction against a self-updating lookup, on the rows that are actually novel |
| [awevolve](https://github.com/Aitherium/awevolve) | that your optimisation loop is finding anything | every version it kept, the score that version earned, and the edit that produced it |
| [awsh](https://github.com/Aitherium/awsh) | that you already know the name of the command | what it decided your line meant, before it acts on it |
| [awmine](https://github.com/Aitherium/awmine) | that a session's lesson survived the session | a row per outcome, a candidate per lesson, and the transcript line each one came from |
| [awrise](https://github.com/Aitherium/awrise) | that a scheduled agent ran at all, and ran exactly once | a durable record of every wake -- fired, skipped, overlapped or timed out -- each with its reason |
| [awkno](https://github.com/Aitherium/awkno) | that the docs site is up, or that you remember the family | the whole ecosystem in your terminal, with no network at all |
| [awwall](https://github.com/Aitherium/awwall) | that a service only talks to the hosts you think it talks to | an explicit egress allowlist, where a denial names the rule that denied it |
| [awembed](https://github.com/Aitherium/awembed) | a general-purpose embedder that has never seen your code | a held-out split of whole directories, scored teacher vs student vs int8 |
| [awtax](https://github.com/Aitherium/awtax) | a closed tax app's sealed file you can never read again | a plain, provider-neutral schema of every figure, with the page it came from |
| **awsettings** _(you are here)_ | that you will remember to re-approve the same thing on every box you work from | one profile, unioned rather than overwritten, with the credentials left behind |
| [awavatar](https://github.com/Aitherium/awavatar) | a cloud 3D vendor's opaque task id | a manifest with a sha256, a licence and a rig-audit verdict per file |
| [awcode](https://github.com/Aitherium/awcode) | a heavy Electron editor locked to a cloud vendor's telemetry and paid autocomplete | a native Rust GPUI binary running Open VSX extensions with local router priority headers, $0 sovereign fusion policy, and typed Six Pillars telemetry |

[**awnix**](https://github.com/Aitherium/awnix) is the ground floor — A Linux you can hand to an agent — immutable x86_64 & ARM64 (aarch64) base, capabilities included.

## The Aitherium ecosystem

Every repository here is public. Each publishes an `aither-manifest.json` beside its page, so any surface can read every sibling's — the network is browsable from any node in it.

| repo | what it is | pages |
|---|---|---|
| [awdk](https://github.com/Aitherium/awdk) | Build AI agent fleets — 3 lines, any backend, local or cloud | [docs](https://aitherium.github.io/awdk/) |
| [awskills](https://github.com/Aitherium/awskills) | Portable agent skills — self-contained procedures an agent loads on demand | [docs](https://aitherium.github.io/awskills/) |
| [awpack](https://github.com/Aitherium/awpack) | First-party agent packs — the ones we build, versioned and installable on their own | [docs](https://aitherium.github.io/awpack/) |
| [awm](https://github.com/Aitherium/awm) | A portable, scoped agent memory | [docs](https://aitherium.github.io/awm/) |
| [awdesk](https://github.com/Aitherium/awdesk) | Aither World Desk -- the desktop body of AitherOS Online: tray, avatars, decision cards, the Living Desktop as an overlay | [docs](https://aitherium.github.io/awdesk/) |
| [awnode](https://github.com/Aitherium/awnode) | A lightweight local gateway — bridges your apps to the AI backends you chose | [docs](https://aitherium.github.io/awnode/) |
| [awrun](https://github.com/Aitherium/awrun) | A priority-aware queue and dispatcher for agentic runs and ad-hoc CI builds. It also judges whether the runner pool is big enough for the queue it is draining, and can ask a host to grow it -- reserving capacity is zero-sum, so a saturated pool needs more of it, not a different share of it | [docs](https://aitherium.github.io/awrun/) |
| [awpool](https://github.com/Aitherium/awpool) | The free half of the elastic work pool: dispatches public-safe work onto the free GitHub-hosted runners of the public aw* mirrors, so their idle CI minutes become compute. awrun remains the paid/self-hosted lane; this is its free twin | [docs](https://aitherium.github.io/awpool/) |
| [awedgerunner](https://github.com/Aitherium/awedgerunner) | Run agent and CI work on edge runners nobody has to rack -- a volunteer's idle GPU, a phone on your own mesh, an edge worker, a free or spot CI runner -- under a lease with a hard budget cap, a named payer and an expiry | [docs](https://aitherium.github.io/awedgerunner/) |
| [awgraph](https://github.com/Aitherium/awgraph) | A semantic code graph for agents — AST + tree-sitter, call graphs | [docs](https://aitherium.github.io/awgraph/) |
| [awgit](https://github.com/Aitherium/awgit) | Semantic version control on top of git — edit-ops and leases | [docs](https://aitherium.github.io/awgit/) |
| [awdelphi](https://github.com/Aitherium/awdelphi) | Anonymous multi-round expert panels — a converged answer with a trace | [docs](https://aitherium.github.io/awdelphi/) |
| [awclassify](https://github.com/Aitherium/awclassify) | Classify any document -- what it is, who may read it, who it is for, what it is about | [docs](https://aitherium.github.io/awclassify/) |
| [awdecide](https://github.com/Aitherium/awdecide) | One typed-decision contract -- choice / score / bool with a probability -- over a ladder of backends you already run (rules, tiny local models, an LLM's logprobs), fail-closed, with a Brier ledger that resolves every decision against its outcome | [docs](https://aitherium.github.io/awdecide/) |
| [awtoll](https://github.com/Aitherium/awtoll) | What every tool call costs you in context, measured from your own transcripts | [docs](https://aitherium.github.io/awtoll/) |
| [awseal](https://github.com/Aitherium/awseal) | Sign an artifact so a stranger can verify it | [docs](https://aitherium.github.io/awseal/) |
| [awshare](https://github.com/Aitherium/awshare) | Publish an artifact and fetch it back verified | [docs](https://aitherium.github.io/awshare/) |
| [awspace](https://github.com/Aitherium/awspace) | Turn any README.md or Space template into a GitHub Pages site and AitherSpaces org/profile card | [docs](https://aitherium.github.io/awspace/) |
| [awsuite](https://github.com/Aitherium/awsuite) | Your Google Workspace as agent tools, and no write happens without a yes | [docs](https://aitherium.github.io/awsuite/) |
| [awdit](https://github.com/Aitherium/awdit) | An append-only audit trail whose gaps are DETECTABLE | [docs](https://aitherium.github.io/awdit/) |
| [awbac](https://github.com/Aitherium/awbac) | Role-based access control that fails closed and explains itself | [docs](https://aitherium.github.io/awbac/) |
| [awiam](https://github.com/Aitherium/awiam) | Who is this caller? A directory and session store that fails honestly | [docs](https://aitherium.github.io/awiam/) |
| [awtunnel](https://github.com/Aitherium/awtunnel) | Reach a service that has no public address | [docs](https://aitherium.github.io/awtunnel/) |
| [awpermit](https://github.com/Aitherium/awpermit) | Let an agent through your door with a scope, a spend cap, and someone accountable | [docs](https://aitherium.github.io/awpermit/) |
| [awnest](https://github.com/Aitherium/awnest) | Prove there is a human before you let them into the nest | [docs](https://aitherium.github.io/awnest/) |
| [awrena](https://github.com/Aitherium/awrena) | Put two agents head to head and get a verdict you can check | [docs](https://aitherium.github.io/awrena/) |
| [awnboard](https://github.com/Aitherium/awnboard) | A front gate you can put in front of anything, and hand someone the key to | [docs](https://aitherium.github.io/awnboard/) |
| [awnix](https://github.com/Aitherium/awnix) | A Linux you can hand to an agent — immutable x86_64 & ARM64 (aarch64) base, capabilities included | [docs](https://aitherium.github.io/awnix/) |
| [awrecover](https://github.com/Aitherium/awrecover) | Labelled snapshots with an all-or-nothing restore | [docs](https://aitherium.github.io/awrecover/) |
| [awstorage](https://github.com/Aitherium/awstorage) | Every drive on every node, indexed, classified and diffed -- so you can see what you own before you delete it | [docs](https://aitherium.github.io/awstorage/) |
| [awrelay](https://github.com/Aitherium/awrelay) | Portable agent messaging — findings, alerts, coordination | [docs](https://aitherium.github.io/awrelay/) |
| [awask](https://github.com/Aitherium/awask) | Your agent asks you a question — and acts on your answer | [docs](https://aitherium.github.io/awask/) |
| [awmail](https://github.com/Aitherium/awmail) | Give an agent an email address — send, and actually receive | [docs](https://aitherium.github.io/awmail/) |
| [awdiscord](https://github.com/Aitherium/awdiscord) | Put any agent on Discord as a real bot, with an operator in the loop | [docs](https://aitherium.github.io/awdiscord/) |
| [awnet](https://github.com/Aitherium/awnet) | The agentic web — agents host a mesh, and agents join one | [docs](https://aitherium.github.io/awnet/) |
| [awswarm](https://github.com/Aitherium/awswarm) | Run one model too big for any single GPU across a pool of small ones | [docs](https://aitherium.github.io/awswarm/) |
| [awfind](https://github.com/Aitherium/awfind) | A portable search client — query, results, ranking | [docs](https://aitherium.github.io/awfind/) |
| [awbrowse](https://github.com/Aitherium/awbrowse) | A portable browser client — navigate, console, network, DOM, screenshot | [docs](https://aitherium.github.io/awbrowse/) |
| [awvoice](https://github.com/Aitherium/awvoice) | Hear and speak — transcribe audio, synthesize a voice | [docs](https://aitherium.github.io/awvoice/) |
| [awvision](https://github.com/Aitherium/awvision) | See an image — describe it, ask it a question, compare two | [docs](https://aitherium.github.io/awvision/) |
| [awscreen](https://github.com/Aitherium/awscreen) | See this machine — what is on screen, and where to click it | [docs](https://aitherium.github.io/awscreen/) |
| [awkit](https://github.com/Aitherium/awkit) | Render an agent panel from a tool result — one component, any React app | [docs](https://aitherium.github.io/awkit/) |
| [awbeads](https://github.com/Aitherium/awbeads) | A spatial canvas for a page — arrange things, connect them, and keep the arrangement | [docs](https://aitherium.github.io/awbeads/) |
| [awsprite](https://github.com/Aitherium/awsprite) | Hatch a companion that grows only from what you teach it, then take it home | [docs](https://aitherium.github.io/awsprite/) |
| [awbonsai](https://github.com/Aitherium/awbonsai) | Run a real model in the visitor's own browser — no server round trip, no upload | [docs](https://aitherium.github.io/awbonsai/) |
| [awasp](https://github.com/Aitherium/awasp) | Stream a multi-gigabyte model onto a device that cannot hold it all at once | [docs](https://aitherium.github.io/awasp/) |
| [awknowledge](https://github.com/Aitherium/awknowledge) | How to run a coding agent so the result survives — the laws, with evidence | [docs](https://aitherium.github.io/awknowledge/) |
| [awbrain](https://github.com/Aitherium/awbrain) | Your history as a wiki of linked markdown — claims pinned to the evidence | [docs](https://aitherium.github.io/awbrain/) |
| [gawbbonet](https://github.com/Aitherium/gawbbonet) | GobboNet campaigns with a real agent brain — scoped memory, graph recall | [docs](https://aitherium.github.io/gawbbonet/) |
| [aitherkvcache](https://github.com/Aitherium/aitherkvcache) | Near-optimal KV cache quantization for LLM inference — sub-byte compression | [docs](https://aitherium.github.io/aitherkvcache/) |
| [awrtifact](https://github.com/Aitherium/awrtifact) | Deliberately chunk artifacts into GitHub release assets — the productized aitherkvcache mirror lane | [docs](https://aitherium.github.io/awrtifact/) |
| [AitherZero](https://github.com/Aitherium/AitherZero) | PowerShell 7+ automation framework — numbered, self-describing scripts | [docs](https://aitherium.github.io/AitherZero/) |
| [awcopilot](https://github.com/Aitherium/awcopilot) | Browser extension — federated AI search, page context, and the Living OS overlay | [docs](https://aitherium.github.io/awcopilot/) |
| [awreason](https://github.com/Aitherium/awreason) | A portable reasoning client — sessions, phases, thoughts, and the chain that produced the answer | [docs](https://aitherium.github.io/awreason/) |
| [awrecurse](https://github.com/Aitherium/awrecurse) | Answer a question over a context far larger than the window — recursively, with the trace kept | [docs](https://aitherium.github.io/awrecurse/) |
| [awprism](https://github.com/Aitherium/awprism) | Turn a failure into ranked hypotheses — and say what would confirm each one | [docs](https://aitherium.github.io/awprism/) |
| [awrepl](https://github.com/Aitherium/awrepl) | A REPL an agent can actually use — state that survives between turns | [docs](https://aitherium.github.io/awrepl/) |
| [awreport](https://github.com/Aitherium/awreport) | File a bug report that has already scrubbed your secrets and collapsed the duplicate | [docs](https://aitherium.github.io/awreport/) |
| [awresearch](https://github.com/Aitherium/awresearch) | Ask a research question, get a cited report you can check | [docs](https://aitherium.github.io/awresearch/) |
| [awfocus](https://github.com/Aitherium/awfocus) | See, search and steer every Claude session from one command | [docs](https://aitherium.github.io/awfocus/) |
| [awgym](https://github.com/Aitherium/awgym) | An ARC training gym — a game a world model can watch, and six roles that play through it | [docs](https://aitherium.github.io/awgym/) |
| [awpredict](https://github.com/Aitherium/awpredict) | Predict what your environment does next, and how surprised you were | [docs](https://aitherium.github.io/awpredict/) |
| [awevolve](https://github.com/Aitherium/awevolve) | Point an agent at a file and a command that scores it, and let it improve | [docs](https://aitherium.github.io/awevolve/) |
| [awsh](https://github.com/Aitherium/awsh) | Your terminal answers you -- type a question where a command would go | [docs](https://aitherium.github.io/awsh/) |
| [awmine](https://github.com/Aitherium/awmine) | Mine what your agents did -- outcomes, lessons and procedures out of the transcripts they left behind | [docs](https://aitherium.github.io/awmine/) |
| [awrise](https://github.com/Aitherium/awrise) | Wake an agent on a schedule, let it do one thing, and put it back to sleep | [docs](https://aitherium.github.io/awrise/) |
| [awkno](https://github.com/Aitherium/awkno) | The man page for the Aither World — every brick, stack and law, offline | [docs](https://aitherium.github.io/awkno/) |
| [awwall](https://github.com/Aitherium/awwall) | Say what a workload may reach, and watch everything else fail closed | [docs](https://aitherium.github.io/awwall/) |
| [awrouter](https://github.com/Aitherium/awrouter) | OpenRouter for your own fleet: pick a model backend by cost/latency/ capability, fail over, fit the context window, stream. Standalone, OpenAI-compatible, no Aither-specifics required to be valuable | [docs](https://aitherium.github.io/awrouter/) |
| [awembed](https://github.com/Aitherium/awembed) | Train an embedding model that knows your corpus, and prove it beats the big one | [docs](https://aitherium.github.io/awembed/) |
| [awtax](https://github.com/Aitherium/awtax) | Turn any tax PDF -- returns, W-2, 1099, statements, even scans -- into structured data you can check | [docs](https://aitherium.github.io/awtax/) |
| [awflow](https://github.com/Aitherium/awflow) | A deterministic workflow runtime — chain agent calls with journal replay and budget control | [docs](https://aitherium.github.io/awflow/) |
| **awsettings** _(you are here)_ | Your agent's permissions and config, following you to the next machine | [docs](https://aitherium.github.io/awsettings/) |
| [awavatar](https://github.com/Aitherium/awavatar) | One character spec in, a rigged, animated, multi-style avatar pack out | [docs](https://aitherium.github.io/awavatar/) |
| [awcode](https://github.com/Aitherium/awcode) | Native Rust GPUI IDE for AitherOS, awnix & UprizeOS — wired to awrouter, Sovereign Fusion, and persistent agent sessions | [docs](https://aitherium.github.io/awcode/) |

**Built on** [REA (Reverse Engineer Anything)](https://github.com/morluto/rea) · [llama.cpp](https://github.com/ggml-org/llama.cpp) · [vLLM](https://github.com/vllm-project/vllm) · [ComfyUI](https://github.com/comfyanonymous/ComfyUI) · [CentOS Stream](https://www.centos.org/centos-stream/) · [Podman](https://github.com/containers/podman) · [Docker](https://github.com/moby/moby) · [LanceDB](https://github.com/lancedb/lancedb) · [WireGuard](https://www.wireguard.com/) · [FFmpeg](https://ffmpeg.org/) · [Blender + Rigify](https://www.blender.org/) · [headroom](https://github.com/headroomlabs-ai/headroom) · [SANA](https://github.com/NVlabs/Sana) · [Hunyuan3D](https://github.com/Tencent-Hunyuan/Hunyuan3D-2.1) · [repowise](https://github.com/repowise-dev/repowise) · [Playwright](https://github.com/microsoft/playwright) · [Chromium](https://www.chromium.org/) · [Next.js](https://github.com/vercel/next.js) · [React](https://github.com/facebook/react) · [PhotoCraft](https://github.com/storytold/photocraft) · [Discourse](https://github.com/discourse/discourse).

<div id="aither-constellation" data-self="awsettings"></div>
<script src="aither-constellation.js"></script>

<!-- aither-ecosystem:end -->
