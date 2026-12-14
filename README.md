# Pi Smart Approval

A dependency-free TypeScript extension for **Pi on Linux / Node ≥22.19**. The latest live tests ran on Pi 1.10.0. See the compatibility notes for what they cover. Provides deterministic tool approval, soft filesystem write scopes, timed dialogs, pending-request review, explicit agent trust, and optional advisory models. No Pi core changes.

**This is an advisory interception layer, NOT a sandbox or a complete security boundary.** It cannot constrain an approved subprocess, a hostile extension, a remote agent, or changes made after its hook returns. Read [SECURITY.md](SECURITY.md) before relying on it. This is an initial security foundation, not an independently audited security product.

## Install

For an explicit, one-process load (no installation or config change):

```sh
pi -e /absolute/path/to/pi-smart-approval/src/index.ts
```

For persistent installation, manually add the repository's absolute directory to your global Pi `settings.json` `extensions` array, preserving existing entries. Alternatively place the repository under `~/.pi/agent/extensions/pi-smart-approval/`; its package manifest declares `src/index.ts`. Install globally rather than relying on project extensions: untrusted projects skip project-local extension loading. Do not load the extension twice. No `npm install` or build is required.

Loading during a running session requires Pi's supported reload mechanism; simply creating these files does not protect the current coding session. This implementation has not modified your real Pi configuration or installed itself globally.

## Default behavior

- Built-in `read`: auto-allow ordinary files; sensitive resources deny by default.
- Built-in `write`/`edit`: ordinary files under CWD are writable; outside writes ask.
- Verified global skills directories `~/.agents/skills` and `${getAgentDir()}/skills` are additional default writable roots. Discovery and write permission are independent.
- Detected mutations of Pi settings, this extension's source, `AGENTS.md`, or `CLAUDE.md` require fresh manual approval.
- Routine shell inspection runs without a dialog. Examples include `ls -la && pwd`, `ls | head -n 10`, `cat "README.md"`, `grep -n TODO README.md`, and `find . -name '*.ts'`. Each stage must pass the same safety checks. Sensitive reads such as `cat .env` and `cat ~/.ssh/id_ed25519` never qualify for automatic approval.
- Ordinary `git push` always asks for one-time approval. Recognized force and mirror pushes are denied by default. Other Git operations, recursive content searches, arbitrary scripts, and shell commands with expansions or redirections still need review or are denied. Git inspection can run helpers set by repository configuration. Other simple commands can offer exact approval for the session or a permanent rule. Approved commands are not sandboxed.
- `SMART_DENY` is blocked unless `reviewDeny` is enabled. `HARD_DENY` is a separate veto for narrowly recognized host-volume destruction signatures.
- Approval dialogs work in Pi's native TUI and RPC mode when the client can answer extension UI requests. Set `PI_SMART_APPROVAL_RPC_DIALOGS=false` to disable RPC dialogs; print/JSON modes and any nonempty `CI` deny calls needing human input. Policy administration commands remain local-TUI-only.
- `smart: false` disables automatic smart allows, **not enforcement**.

## Commands

### `/smart-approval-mode`

Open the profile picker in the TUI, run `/smart-approval-mode next` to cycle, or pass a profile name. The footer shows the selected profile. It resets to `accept-edits` when Pi starts or replaces the session, including `/reload`.

| Profile | Behavior |
|---|---|
| `read-only` | Allow verified reads under the usual policy. Block writes and commands with unverified effects. |
| `accept-edits` (default) | Auto-approve eligible reads and structured `write`/`edit` calls. Review Bash mutations. |
| `accept-edits-and-exec` | Also auto-approve checked `mkdir`, `touch`, and non-overwriting `cp -nT` calls. Build scripts and arbitrary Bash still need review. |
| `manual` | Require fresh approval for each eligible call. Ignore saved allows and do not offer reuse. Default denials still apply. |
| `auto-approve` | Use deterministic approval first. Send eligible shell mutations to a separate LLM call when `analysis.enabled` is true. Ask a person if review does not authorize the call. |
| `yolo` (limited) | Skip optional LLM review. Auto-approve checked shell writes and shallow `ls` and `stat`. In Pi 1.10.0, allow simple built-in Codemode wrappers and check their nested calls separately. |

To enable limited YOLO, run `/smart-approval-mode yolo` in the local TUI. Read the warning and select `Yes, enable limited YOLO`. The default answer is No. The extension exposes no agent tool or RPC command to switch profiles. Run `/smart-approval-mode accept-edits` to return to the default profile.

Profiles cannot override vetoes, protected Pi writes, writable scope, or manual ask and deny rules. `smart: false` still disables smart auto-approval. The hard override only lifts the hard veto. There is no in-session Off setting. To run vanilla Pi without changing saved settings, start a separate process with `pi --no-extensions`. This disables all extensions for that process.

### `/smart-approval`

Shows enforcement status, policy path, active agent, and auxiliary-model usage. Offers:

- Edit the complete versioned settings JSON (rules, scope, discovery paths, model selections, budgets, timeout, deny-review). Saving requires separate explicit confirmation of the full policy.
- Per-directory write controls for candidate global skills and agent locations.
- Add/clear session-only writable paths (existing read-only restrictions remain).
- Inspect the last 20 audit decisions.
- Trust/revoke (via settings), activate, or deactivate an agent definition.
- Toggle hard override with a responsibility warning; diagnose/reload policy.

JSON editing is the settings interface for advanced fields; there is no graphical model or rule builder. All persistent changes use private atomic writes. Concurrent changes detected during confirmation reject the save.

### Approval dialogs

Show decision, effect/risk, canonical resources, outside-scope status, an exact operation digest, full arguments (locally only), and any model advice. Actions:

- Allow once / Deny.
- Session approval for reusable, fully modeled operations.
- Always allow an **exact operation** only for eligible non-deny operations within authorized scope; shell rules additionally bind the inherited shell-environment digest.

Protected configuration, detected writes to `AGENTS.md` and `CLAUDE.md`, Git pushes, outside-scope writes, opaque tools, and explicit `ALWAYS_ASK` never receive reusable approval options. SMART_DENY never offers persistence. Creating an always-allow rule requires a **second explicit confirmation** showing its rule key and scope; after saving, the call is re-evaluated and runs only if that exact saved rule authorizes it. A policy-file change during review rejects the save.

### `/pending-approvals`

An approval expires after 120 seconds by default, returns `APPROVAL_TIMEOUT`, and stores metadata. The command lists requests, allows review/rejection/removal, and displays session/key/time/reason. **Reviewing grants no permission and never replays anything.** Ask the agent to reconsider and reissue; it must pass current validation and approval again. Supersession is reported as unknown.

For privacy, raw arguments, file contents, and resource paths are not stored. Consequently exact details must be inspected in the originating transcript using the operation key. Full offline reconstruction is intentionally unavailable. Pending records survive restart; session grants, active agent selection, and hard override do not persist.

## Configuration

Global policy: `${getAgentDir()}/smart-approval/config.json` (normally `~/.pi/agent/smart-approval/config.json`). Missing file uses safe defaults. Invalid files deny intercepted calls. State directories must be owned by the current user, mode `0700`; files written by the extension use `0600`. No automatic policy migrations or permissive fallback.

See [configuration reference](docs/CONFIGURATION.md), [minimal example](examples/minimal.json), and [stricter example](examples/strict.json). Paths in policy JSON must be absolute; replace example placeholders before use. Change policy through `/smart-approval`, or edit it yourself outside the agent. Global settings are reloaded for every decision and immediately revalidated before returning authorization.

Project `.pi/smart-approval.json` is **restriction-only**: version, additional `readOnly` paths, and ask/deny rules. It cannot grant permissions or enable models/overrides. Even a trusted project cannot weaken global policy. Invalid project policy fails closed.

### Hard override

Off by default. TUI activation warns and requires confirmation. Environment activation requires both exact boolean strings:

```sh
PI_SMART_APPROVAL_HARD_OVERRIDE=true \
PI_SMART_APPROVAL_ACKNOWLEDGE_RISK=true \
pi -e /absolute/path/to/pi-smart-approval/src/index.ts
```

Pi's supported extension flag API provides `--smart-approval-hard-override --smart-approval-acknowledge-risk`. A warning is printed to stderr outside TUI; interactive activation additionally confirms responsibility. These only disable the hard veto: the operation becomes SMART_DENY and still needs deny-review enabled and fresh authorization. Headless runs cannot authorize it. Override is never written to policy. Environment/CLI flags explicitly request activation again on reload; TUI-only override is discarded.

### Optional models

Disabled by default. Set `analysis.enabled: true` in `/smart-approval` to use the current model in a separate call. Set both `analysis.provider` and `analysis.model` to use a dedicated model. Then select `/smart-approval-mode auto-approve` for the session. This profile uses the LLM, not `decisionModel`. Other profiles can still use the optional classifier before the LLM for advice.

Calls use supported `ctx.modelRegistry.complete()` / `classify()` APIs with separate context. No conversation messages, raw arguments, operands, patterns, paths, or source contents are sent. The LLM receives the checked effect and limited operation metadata. It receives no paths, contents, search terms, or conversation history. This deliberately sacrifices classification precision for privacy. Output is strictly validated and cannot override deterministic vetoes. If `shellModelAssist` is enabled, eligible standalone `grep` calls go to optional model review instead of the default deterministic allow. A model can authorize only this tier and only at high confidence. Otherwise it gives advice only. Failures leave the human approval requirement unchanged.

`auto-approve` can review checked `mkdir`, `touch`, and `cp -nT SOURCE DESTINATION` calls. Optional standalone `grep` model review also qualifies when `shellModelAssist` is on. A validated `SMART_ALLOW` must report confidence of at least 0.95. A notification identifies LLM approval after the extension rechecks policy and paths. If the reviewer forwards a call, the dialog shows its brief reason. If no valid review is available, the dialog says so. Protected writes, explicit ask or deny rules, unverified programs, and calls that fail scope checks never get model approval.

Per-layer call budgets, bounded inputs, 256 output-token LLM limits, timeouts, and an in-memory safe-advice cache constrain usage. `/smart-approval` shows calls, returned tokens, provider-reported catalog cost, and failures. No dollar-accurate spending cap or guaranteed classifier token cap is claimed. Unreported costs/aborted requests may still be billable. No paid calls were made during development.

## Agent/skills interoperability

See [compatibility investigation](docs/COMPATIBILITY.md). Pi does not provide a universal active-subagent identity or core Markdown-agent permission model. Trust and agent activation are therefore **explicit for this session only**; no source is inferred from tool arguments. A child process must load its own protection extension.

Trust binds the canonical path and SHA-256 of the **entire definition**. Any edit invalidates translated permissions. Remove the record in settings to revoke. `tools:` and `allowed-tools:` never grant authority. Supported frontmatter subset:

```yaml
---
name: reviewer
permissions:
  ask:
    - "Bash(git status)"
  allow:
    - "Read(README.md)"
---
```

Only exact `Bash(command)` and `Read(path)` entries are translated; wildcards/other dialects do not grant anything. `smartApprovalRules` can contain rules from this extension's schema. All inherited permissions remain subject to hard veto, config approval, filesystem scope and opaque-effect restrictions.

## Verification

```sh
npm test
# The lifecycle test auto-detects an installed Pi (a `pi` on PATH linked into its npm package, Pi's
# managed installer, or common global npm prefixes) and skips if none is found. Override explicitly:
PI_SMART_APPROVAL_TEST_PI_ROOT=/absolute/path/to/node_modules/@earendil-works/pi-coding-agent npm test
# Live harnesses (temporary agent dir, local scripted model, inert markers):
npm run e2e:rpc
npm run e2e:tui
```

Tests execute no destructive payloads and no paid model requests. Shell attacks are strings evaluated by pure functions; filesystem tests use inert temporary fixtures only. `npm run e2e:rpc` and `npm run e2e:tui` exercise real Pi RPC/TUI processes using inert markers and scripted local model responses; see [the verification boundary](docs/COMPATIBILITY.md#verification-boundary) for scope and limitations.

## Troubleshooting

- **Too many shell prompts:** check the profile in the footer and the global `smart` setting. An unsafe shell environment or workspace entry on `PATH` stops shell auto-approval. For searches, pass explicit ordinary files to `grep` or `rg`; recursive searches can read secrets. Use structured tools for edits.
- **`SECURITY_ENGINE_FAILURE`:** check schema/version, private storage permissions, changed agent files, and diagnostic command. No raw exceptions/arguments are logged.
- **`REVALIDATION_FAILED`:** file, symlink, policy, trust, or session state changed during review. Reconsider and reissue.
- **No RPC prompt:** check that the client supports extension UI requests and that `PI_SMART_APPROVAL_RPC_DIALOGS` is not `false`; any nonempty `CI` still disables dialogs, including `CI=false`. Calls needing approval then deny rather than wait.
- **Global skills stay read-only:** check `readOnly`; removing a path from `writable` does not disable built-in default roots. Add a read-only exclusion instead.
- **Changed skill discovery list:** use Pi `/reload`. Filesystem authorization changes apply on the next call; resource discovery changes require reload.

See [security boundary](SECURITY.md) and [remaining limitations/upstream proposals](docs/COMPATIBILITY.md).
