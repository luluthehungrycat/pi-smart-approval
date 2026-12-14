# Configuration v1 and precedence

All global fields are required when a file exists; unknown fields are rejected. The minimal example is the complete default schema. A missing file—not a partial file—selects defaults. There is no migration to apply automatically.

| Field | Meaning |
|---|---|
| `version` | Exactly `1` |
| `smart` | Boolean; false asks instead of ordinary deterministic auto-allows |
| `timeoutMs` | Approval timeout, integer 10–3,600,000; default 120,000 |
| `reviewDeny` | Boolean, default false; enables manual review of SMART_DENY, not technical/manual-deny failures |
| `writable` | Additional absolute writable roots, recursively; exact files can be listed |
| `readOnly` | Absolute excluded write roots, including under CWD/default global skills roots |
| `skillPaths` | Absolute additional discovery paths returned through `resources_discover`; not write permissions |
| `rules` | Array of manual rules below |
| `trustedAgents` | `{path: absolutePath, digest: SHA256_of_entire_file}` records; activation is separately session-only |
| `analysis` | Optional chat analysis configuration |
| `decisionModel` | Optional typed-classifier configuration; explicit provider/model required when enabled |
| `shellModelAssist` | Optional boolean, absent/false by default. When true, `smart` is true, the call is reusable and in the deterministic shell `model` tier, and an enabled analysis or decision model returns `SMART_ALLOW` with confidence at least 0.95, the call may be authorized without a dialog. It cannot override vetoes, protected paths, scope checks, `ALWAYS_ASK`, or unattended denial. Existing configuration files remain valid without this field. |

An analysis configuration contains `enabled`, `maxCalls` (integer 0–1000), `maxInputChars` (100–16000), `timeoutMs` (10–120000), and optional **paired** `provider` and `model` nonempty strings. Defaults: disabled, 10 calls per session, 4000 input characters and 10000 ms. LLM output limit is fixed at 256 tokens. Classifier state is small/fixed metadata; its protocol has no verified strict token ceiling. Provider availability/auth is resolved by Pi, not stored here. Use Pi's model configuration for compatible endpoints.

## Rules

```json
{
  "tool": "write",
  "action": "ALWAYS_ASK",
  "path": "/absolute/project/security"
}
```

`tool` is an exact tool name or `*`. `action` is `ALWAYS_ALLOW`, `ALWAYS_ASK`, or `ALWAYS_DENY`. Optional `path` is a canonical resource-prefix boundary, **not a glob**. Optional `key` is the 64-character lowercase hex operation digest shown in dialogs/denials. Matching requires all supplied selectors.

An ALWAYS_ALLOW rule **requires** `key`. The digest covers deterministic sorted JSON of the complete call `{tool,input}` and CWD. Thus changing content, arguments, timeout, or path spelling changes the operation. A key is not a secret; do not use it as authentication. Broad allow rules without exact keys are invalid, even when intended as exceptions. To make an exceptional permanent SMART_DENY allowance, deliberately add an exact rule through settings; opaque/config/outside guards still apply.

Order of rules does not confer priority. Deny wins over ask, which wins over allow. Agent-derived rules have no privileged precedence. ALWAYS_DENY cannot be undone through reviewDeny.

## Deterministic precedence

1. Unreliable validation, unsupported platform, multiply linked/special files, invalid configuration, engine/UI/storage failures: block, no approval fallback.
2. Recognized HARD_DENY signatures: block unless explicitly acknowledged session override is active. Override maps to SMART_DENY, never to allow.
3. Matching ALWAYS_DENY: block without review. The `read-only` session profile also blocks writes and operations with unverified effects. Protected Pi mutation: fresh exact-operation manual approval, no reusable grants. (A deterministic hard or sensitive denial can be stricter; config is never auto-authorized.)
4. Matching ALWAYS_ASK requires fresh approval; it cannot be satisfied by session grants. Matching exact allow is considered only after invariant checks.
5. Opaque or unknown effects require fresh review or default denial. Opaque review includes possible configuration and outside writes.
6. Writes outside authorized roots or under a read-only exclusion require fresh path-specific approval; tool allow rules cannot bypass this. An approved one-off operation is the explicit path authorization.
7. The `manual` profile requires fresh approval and ignores exact allow rules and grants. In other profiles, an exact manual allow can override smart classification within authorized scope. Otherwise valid session grants apply only to nonopaque, nonprotected, in-scope, non-ALWAYS_ASK operations; grants include operation and filesystem/policy fingerprint. Shell grants additionally bind the shell environment digest and are invalidated by effective policy changes or session restart/tree change.
8. If smart mode is enabled, the active profile controls which verified operations auto-allow. Structured tools deny sensitive resources by default. Recognized shell reads of sensitive paths require fresh review.
9. Model advice cannot grant permission except in the checked `auto-approve` tier or the scoped `shellModelAssist` tier. Unknown operations fall back to ask. Unattended operations needing review deny immediately.

## Shell classification and grants

The parser accepts literal words, single quotes, and double quotes without expansions or escapes. It accepts `|`, `&&`, `||`, and `;` only for automatic approval if every stage qualifies as read-only. Redirections, background execution, substitutions, globs, line breaks, and environment assignments do not qualify. Compound commands cannot receive reusable grants.

The read-only tier covers `pwd`, `true`, `whoami`, argument-free `date`, `echo`, and restricted forms of `uname`, `ls`, `cat`, `head`, `tail`, `wc`, `stat`, `file`, `du`, `diff`, `grep`, `rg`, and `find`. Content readers require explicit, ordinary workspace files or input from a verified pipeline stage. Directory content searches do not qualify. `find` only lists names or metadata and accepts a limited set of predicates. It cannot run commands or delete files.

If `shellModelAssist` is true, eligible standalone `grep` calls enter model review instead of the deterministic tier. Enabled model analysis must return `SMART_ALLOW` with confidence at least 0.95 or the call still needs human review. The model receives no paths, patterns, or other operands. Unattended sessions deny the model tier.

Profiles are session-only. They are not fields in the global or project configuration file. The policy checks simple `touch`, `mkdir`, and `cp -nT` calls against writable scope and protected path rules. A copy needs an ordinary source file in the workspace and a destination that does not exist. `accept-edits-and-exec` allows these checked writes without a model.

In `auto-approve`, the same checked writes need review. The extension requests an independent LLM response only if `smart` and `analysis.enabled` are true. It uses the configured model and the existing call budget and timeout. It sends fixed metadata about the checked operation, not the command text. A validated `SMART_ALLOW` at confidence 0.95 or higher can authorize the call after fresh policy and path checks. Other outputs, unavailability, and timeouts fall back to human review. Expired and unattended approvals remain denied. Opaque commands, protected or outside-scope writes, and manual ask or deny rules do not qualify.

An unsafe inherited environment disables shell auto-allow and reuse: exported `BASH_FUNC_*`, `BASH_ENV`, `ENV`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `SHELLOPTS`, `BASHOPTS`, empty `PATH`, or relative, parent-traversing, or workspace `PATH` entries.

Simple, non-vetoed shell commands can offer session or permanent exact grants unless the program is ungrantable (including shells, `eval`, `exec`, `env`, `sudo`, `xargs`, `nohup`, `timeout`, `ssh`, `curl`, and `wget`), an interpreter uses inline-code flags, or an argument names an outside, sensitive, or protected path. Session grants bind exact tool input, CWD, shell-environment digest, and effective policy; policy changes invalidate them and session restart/tree change clears them. The dialog states the reuse scope and that the shell is not sandboxed: a grant covers every direct and indirect effect of that exact command. Allow once creates no grant.

Persistent shell `ALWAYS_ALLOW` rules use a rule key over the complete call, CWD, and shell-environment digest. This differs from the operation key shown for general identification; a plain bash operation key does not authorize a persistent shell allow. `ALWAYS_DENY` and `ALWAYS_ASK` may match either key. Saving a permanent rule requires a second select confirmation showing its tool, rule key, and scope. Cancel, timeout, or invalid reply saves nothing and blocks execution (`PERSIST_CANCELLED`, `PERSIST_CONFIRMATION_TIMEOUT`, or `INVALID_APPROVAL_REPLY`). Saving checks that global policy has not changed, appends the exact rule, then re-evaluates the call; it runs only if that rule now authorizes it.

For SMART_DENY, manual review must be enabled **before** any reusable session approval is considered. SMART_DENY persistence is unavailable in the approval dialog. File hardlinks and technical failures cannot be manually excused.

Limited `yolo` starts from the checked shell writes of `accept-edits-and-exec`. It skips optional LLM review and also allows shallow `ls` and `stat` outside the workspace. It does not extend automatic approval to recursive inspection or shell reads of out-of-workspace contents. Path checks, hard vetoes, protected configuration, explicit rules, `smart: false`, and headless behavior still apply. The local TUI asks for Yes each time the user enters the profile. It does not persist the choice.

In Pi 1.10.0, limited YOLO can skip the outer prompt for a built-in Codemode script made only of literal `tools.read`, `tools.write`, `tools.edit`, or `tools.bash` calls. For example, `return await tools.read({path: "README.md"});` qualifies. `Promise.all` and `Promise.allSettled` can batch these calls. Each nested call still passes through policy. Arbitrary JavaScript, model calls, session storage calls, and other tool wrappers still need review.

Ordinary `git push` requires a fresh yes. Recognized force and mirror pushes are denied by default. Writes to Pi settings, `AGENTS.md`, or `CLAUDE.md` cannot receive session or permanent approval.

## Roots and path handling

CWD, `~/.agents/skills`, and `${getAgentDir()}/skills` are default writable. `readOnly` subtracts from those roots; it takes priority over `writable`/session additions. Roots and resources are canonicalized. Existing symlinks resolve through realpath; nonexistent suffixes use their existing ancestor. Dangling links, permission errors, `..` traversal spellings, file URLs, multiply-linked files and special files fail closed. Use an unambiguous absolute path instead of `..` or `file://`.

A listed file root authorizes that exact file; a directory root authorizes descendants. Protection checks use both lexical and canonical spelling so aliases cannot hide `.pi` content. The entire installed extension directory is protected. Global agent state outside its skills subtree is protected. CWD/root checks are independent of tool-level rules.

The global path controls also list Claude/OpenCode skills and agent locations. They are **not default writable/discovered**, because installed Pi does not automatically discover them. Add custom paths in `writable` or `skillPaths` according to the distinct intent. Session-only additions disappear on restart/reload.

## Project configuration

Only this shape is allowed:

```json
{
  "version": 1,
  "readOnly": ["/absolute/project/security"],
  "rules": [{"tool": "bash", "action": "ALWAYS_DENY"}]
}
```

It is read at `${cwd}/${CONFIG_DIR_NAME}/smart-approval.json`. No model/trust/scope grants or overrides are accepted. Unknown/permissive fields block execution rather than silently being ignored. Its modification is itself protected.

## Persistence and privacy

Global policy saves require the manual full-policy confirmation. A pre-save snapshot comparison detects policy changes during review. Files are atomically written via exclusive private temporary files and rename, with fsync. Storage directory symlinks, unsafe modes, wrong directory ownership, and multiply linked existing storage files reject writes. This is not a cross-process transaction or defense against a hostile same-UID process racing filesystem calls.

Audit records retain the last 200 decisions, showing only tool category, decision, fixed reason, timestamp, allow/deny and digest. Pending records contain id/key/tool/session/time/status/fixed reason. Raw arguments and paths are not retained. Pending records require manual removal and have no execution capability. Concurrent records have unique names; audit is not tamper-evident.

Session approvals are memory-only and clear on runtime replacement/tree changes. Policy/trust and target/ancestor identities are rechecked after review and again before the tool hook returns. This does not eliminate the remaining time-of-check/time-of-use window described in SECURITY.md.
