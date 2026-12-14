# Implementation and verification summary

## Delivered

- Installable Pi manifest and modular TypeScript entry point (`src/index.ts`).
- Pure deterministic policy evaluation, exact operation keys, independent scope checks, protected configuration handling, and hard-deny override acknowledgment.
- Canonical existing/nonexistent path handling, symlink checks, hardlink/special-file rejection, effective-scope fingerprints, and post-review revalidation.
- Timed TUI/RPC approvals, session grants, separately confirmed exact persistent rules, session writable additions, and restriction-only project policy.
- Deterministic approval for checked read-only shell stages and exact shell grants for eligible operations. `shellModelAssist` remains optional for eligible standalone `grep` commands.
- Six session profiles selectable in the TUI with `/smart-approval-mode`, including opt-in LLM review and confirmed limited YOLO.
- Private atomic state, bounded argument-free audit, persistent pending metadata, and `/pending-approvals` with no execution/replay capability.
- Explicit whole-file-hash agent trust, conservative frontmatter translation, revocation and per-session activation.
- Optional separate LLM/classifier adapters, structured output validation, call budgets, safe-advice cache, timeout handling, and usage reporting. Advice has no authorization authority.
- README, schema reference, configuration examples, threat model, compatibility investigation, limitations and narrow upstream proposals.

## Verification performed

Initial verification used installed Pi **1.5.1**, Node **22.23.2**. Subsequent live RPC/TUI verification ran on Pi **1.6.0**. The initial final command was:

```sh
PI_SMART_APPROVAL_TEST_PI_ROOT=/home/hermes/.pi/agent/install/releases/1.5.1/node_modules/@earendil-works/pi-coding-agent npm test
```

**46 tests passed, 0 failed, 0 skipped**, including actual installed-loader import with mocked lifecycle contexts. Without the environment variable, only that installed-Pi integration test is skipped. Tests cover policy precedence, headless denial even after a prior session grant, protected config, global skills/nested project config, outside scope, symlink/path traversal/hardlink attacks, changed writable-root aliases, shell composition as synthetic strings, explicit agent trust and snapshot binding, malformed project/global policy, expiry and late responses, pending restart, abort/UI failures, model schemas/failures/timeouts/budgets/cache context, and handler load/restart behavior.

Tests use inert temporary fixtures and mocks. The live RPC and TUI harnesses use an inert marker and a scripted local model. No destructive tool payload was executed, no host Pi configuration was changed, no global installation was performed, no paid provider calls were made, and no API key was inspected or exposed. The stock T3 human UI flow was not run live; see COMPATIBILITY.md. Static TypeScript typechecking was not performed.

The profile and shell update passed 89 unit and lifecycle tests, 20 live RPC checks, and 14 live TUI checks on Pi **1.10.0**. The live harnesses used a scripted local model and inert files in temporary workspaces.

## Acceptance status

This is a functional, tested **conservative foundation**, not a claim that every product acceptance criterion is fully met. The strongest unresolved requirement is complete configuration/filesystem mediation after arbitrary-code approval; Pi's public interception APIs cannot enforce it. The shell policy can auto-approve checked read-only commands. In `accept-edits-and-exec`, it can also auto-approve checked `mkdir`, `touch`, and `cp -nT` calls. Git operations and arbitrary scripts still need review or an exact rule. Full agent-dialect interoperability, automatic delegate policy propagation, detailed pending arguments/supersession tracking, dedicated settings widgets, live model/provider benchmarking, OS sandbox integration, and non-Linux support remain limited or unimplemented. See COMPATIBILITY.md and SECURITY.md before deployment.
