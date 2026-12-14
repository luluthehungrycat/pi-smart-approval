import { lstatSync, realpathSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { canonical, expand, hash, inside, multipleLinks, protectedInstructions, protectedMutation, protectedPath, sensitive, stamp } from './filesystem.ts';
import { analyzeShell, analyzeShellStages } from './shell.ts';
import { isToolOnlyScript } from './codemode.ts';
import type { Call, Config, Environment, Evaluation } from './types.ts';
// Programs whose exact invocation still delegates to arbitrary other commands or remote/privileged
// effects. They never receive session or persistent grants, only fresh one-time review.
const UNGRANTABLE = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh', 'eval', 'exec', 'env', 'sudo', 'su', 'doas', 'pkexec', 'xargs', 'nohup', 'timeout', 'nice', 'ionice', 'watch', 'command', 'builtin', 'source', 'setsid', 'stdbuf', 'chroot', 'unshare', 'nsenter', 'ssh', 'scp', 'sftp', 'rsync', 'curl', 'wget', 'nc', 'ncat', 'socat', 'telnet', 'ftp', 'busybox', 'script', 'expect', 'at', 'batch', 'crontab']);
const INLINE_CODE = new Set(['-c', '-e', '-p', '-E', '--eval', '--print', '--command', '-r', '-x', '-m']);
const INTERPRETERS = /^(?:node|nodejs|deno|bun|python[0-9.]*|pypy[0-9.]*|perl|ruby|php|lua|luajit|tclsh|osascript|pwsh|powershell|awk|gawk|mawk|nawk|sed|jq|vim|vi|nvim|emacs|ed|ex)$/;
// The shell Pi spawns inherits this environment. Function exports, BASH_ENV/ENV, loader injection or a
// relative/workspace PATH entry can change what a literal command runs, so they disable shell reuse.
export function shellContext(env: Environment): { digest: string; safe: boolean } {
  const e = env.shellEnv ?? process.env;
  const names = Object.keys(e).filter(k => /^BASH_FUNC_/.test(k)).sort();
  const path = e.PATH ?? '';
  const entries = path.split(':');
  const cwd = (() => { try { return canonical(env.cwd, env); } catch { return env.cwd; } })();
  const safe = !names.length && !e.BASH_ENV && !e.ENV && !e.LD_PRELOAD && !e.LD_LIBRARY_PATH && !e.LD_AUDIT && !e.SHELLOPTS && !e.BASHOPTS && !!path &&
    entries.every(p => {
      if (!p.startsWith('/') || p.split('/').includes('..') || inside(p, env.cwd)) return false;
      try { return !inside(realpathSync.native(p), cwd); }
      catch (error) {
        // Missing or unsearchable directories cannot supply an executable to Bash either.
        return ['ENOENT', 'ENOTDIR', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '');
      }
    });
  const digest = hash(stable({ ...(e.GREP_OPTIONS ? { grepOptions: e.GREP_OPTIONS } : {}), ...(e.RIPGREP_CONFIG_PATH ? { rgConfig: e.RIPGREP_CONFIG_PATH } : {}), PATH: path, SHELL: e.SHELL ?? null, HOME: e.HOME ?? null, BASH_ENV: e.BASH_ENV ?? null, ENV: e.ENV ?? null, LD_PRELOAD: e.LD_PRELOAD ?? null, LD_LIBRARY_PATH: e.LD_LIBRARY_PATH ?? null, LD_AUDIT: e.LD_AUDIT ?? null, SHELLOPTS: e.SHELLOPTS ?? null, BASHOPTS: e.BASHOPTS ?? null, functions: names.map(n => [n, e[n]]) }));
  return { digest, safe };
}
// Words that look like filesystem paths in a non-routine command. Used only to RESTRICT reuse, never to allow.
function pathLike(word: string, env: Environment): string | undefined {
  const value = word.startsWith('-') && word.includes('=') ? word.slice(word.indexOf('=') + 1) : word;
  if (value.includes('/') || value.startsWith('.') || protectedInstructions(value)) return value;
  if (!value || value.startsWith('-')) return;
  // Bare operands can be filesystem aliases, even without an extension or a slash.
  try { if (lstatSync(resolve(env.cwd, value), { throwIfNoEntry: false })) return value; }
  catch { return value; }
}
export function stable(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v) ?? 'null';
  if (Array.isArray(v)) return '[' + v.map(stable).join(',') + ']';
  return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + stable((v as any)[k])).join(',') + '}';
}
function gitPushArgs(argv: string[]): string[] | undefined {
  if (argv[0]?.split('/').pop() !== 'git') return;
  let i = 1;
  while (i < argv.length) {
    if (['-C', '-c', '--git-dir', '--work-tree'].includes(argv[i])) i += 2;
    else if (/^(?:-[pP]|--(?:paginate|no-pager|no-optional-locks|no-replace-objects|no-lazy-fetch|literal-pathspecs|glob-pathspecs|noglob-pathspecs|icase-pathspecs)|--(?:git-dir|work-tree|config-env)=.+)$/.test(argv[i])) i++;
    else break;
  }
  if (argv[i] === 'push') return argv.slice(i + 1);
}
export function shellRisk(command: string): { decision: Evaluation['decision']; reason: string; fresh?: boolean } {
  // These are veto signatures, NOT a shell parser or proof of safety. Unrecognized syntax still asks.
  if (/\bmkfs(?:\.[\w]+)?\b|\bdd\b[^\n]*\bof=\/dev\//i.test(command) || /\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+(?:--\s+)?\/(?:\s|$)/i.test(command)) return { decision: 'HARD_DENY', reason: 'Recognized host-volume destruction signature' };
  const stages = analyzeShellStages(command);
  const pushes = typeof stages === 'string' ? [] : stages.flatMap(s => { const args = gitPushArgs(s.argv); return args ? [args] : []; });
  const singlePush = typeof stages !== 'string' && stages.length === 1 && pushes.length === 1;
  if (!singlePush && /\b(rm|unlink|shred|sudo|chmod|chown|kill|pkill|systemctl|docker|kubectl|ssh|scp|rsync|terraform)\b|git\s+(reset|clean|checkout|restore|rebase)\b|\bfind\s+[^\n]*\s-delete(?:\s|$)|\b(curl|wget)\b.*[|].*\b(sh|bash|python)\b/i.test(command)) return { decision: 'SMART_DENY', reason: 'Destructive, privileged, remote, or download-execution operation' };
  const pushText = /\bgit\s+push\b/.test(command);
  if (pushes.length || pushText) {
    const force = (arg: string) => arg.startsWith('+') || /^-[A-Za-z]*f[A-Za-z]*$/.test(arg) || /^--(?:fo(?:r(?:c(?:e.*)?)?)?|f|mi(?:r(?:r(?:o(?:r)?)?)?)?|m)(?:=.*)?$/.test(arg);
    if (pushes.some(args => args.some(force)) || (!pushes.length && /\s(?:['"]?\+[^\s]+|['"]?--(?:force|mirror)\S*|['"]?-[a-zA-Z]*f[a-zA-Z]*)(?=\s|$)/.test(command))) {
      return { decision: 'SMART_DENY', reason: 'Git force or mirror push can overwrite remote history', fresh: true };
    }
    return { decision: 'SMART_ASK', reason: 'Git push changes a remote repository and requires fresh human approval', fresh: true };
  }
  if (/\bgit\s+(status|diff|log|show|branch)\b/.test(command)) return { decision: 'SMART_ASK', reason: 'Git inspection/branch operation; repository config, helpers and external diff may execute code' };
  if (/\b(npm|pnpm|yarn|pip|uv|apt|brew|node|python|bash|sh|eval|exec|curl|wget)\b/.test(command)) return { decision: 'SMART_ASK', reason: 'Package, interpreter, network, or shell operation with indirect effects' };
  return { decision: 'SMART_ASK', reason: 'Shell effects cannot be proven, including composition, expansions and inherited shell configuration' };
}
function outsideWritable(path: string, lexical: string, config: Config, env: Environment): boolean {
  const roots = [canonical(env.cwd, env), ...config.writable.map(p => canonical(p, env))];
  const excluded = config.readOnly.map(p => canonical(p, env));
  return !roots.some(r => inside(path, r)) || excluded.some(r => inside(path, r) || inside(lexical, r));
}

// A sound grammar is not sufficient: check the effective paths and utility-specific environment.
function routineShell(command: string, config: Config, env: Environment, context: string) {
  const stages = analyzeShellStages(command);
  if (typeof stages === 'string' || stages.some(s => !s.routine)) return;
  const write = stages.some(s => s.access === 'write' || s.access === 'copy');
  if (write && stages.length !== 1) return;
  const shellEnv = env.shellEnv ?? process.env;
  const root = canonical(env.cwd, env);
  const resources: string[] = [], stamps: string[] = [];
  let protectedWrite = false, outside = false, guarded = false;
  try {
    for (const stage of stages) {
      const [program] = stage.argv;
      if ((program === 'rg' && shellEnv.RIPGREP_CONFIG_PATH) || (program === 'grep' && shellEnv.GREP_OPTIONS)) return;
      for (const [i, raw] of stage.paths.entries()) {
        const path = canonical(raw, env), lexical = resolve(expand(raw, env));
        guarded ||= sensitive(path) || sensitive(lexical) || multipleLinks(path);
        if (write && !(stage.access === 'copy' && i === 0)) {
          if (stage.access === 'copy' && statSync(lexical, { throwIfNoEntry: false })) guarded = true;
          protectedWrite ||= protectedMutation(path, env) || protectedMutation(lexical, env);
          outside ||= outsideWritable(path, lexical, config, env);
        } else {
          // YOLO skips the optional workspace restriction on shallow metadata, never file contents.
          const shallowMetadata = config.profile === 'yolo' && (program === 'stat' ||
            (program === 'ls' && !stage.argv.slice(1).some(a => /^-[A-Za-z0-9]*R/.test(a))));
          guarded ||= (!shallowMetadata && (!inside(path, root) || !inside(lexical, root))) || protectedPath(path, env, false) || protectedPath(lexical, env, false);
          if ((stage.access === 'contents' || stage.access === 'copy') && !guarded && !statSync(path).isFile()) guarded = true;
        }
        resources.push(path);
        stamps.push(stamp(path), stamp(lexical));
      }
    }
  } catch { return; }
  const [first] = stages;
  const [program] = first.argv;
  const legacyModel = config.profile !== 'yolo' && stages.length === 1 && program === 'grep' && config.shellModelAssist === true;
  const reviewEffect = !guarded && !protectedWrite && !outside && config.profile === 'auto-approve' ? (
    program === 'mkdir' ? 'directory-create' as const : program === 'touch' ? 'file-create-or-timestamp-update' as const :
    program === 'cp' ? 'file-copy-no-overwrite' as const : legacyModel ? 'file-search' as const : undefined
  ) : undefined;
  const auto = !guarded && (write ? config.profile === 'accept-edits-and-exec' || config.profile === 'yolo' : !legacyModel);
  const flags: string[] = [];
  if (legacyModel) {
    for (const arg of first.argv.slice(1)) {
      if (!/^-[inwlcHhvEFoqs]+$/.test(arg)) break;
      flags.push(arg);
    }
  } else if (first.access === 'copy') flags.push('-nT');
  return {
    write, resources: [...new Set(resources)], stamps, protectedWrite, outside, auto, guarded,
    reason: guarded ? 'Shell paths include a restricted or unverified resource' : auto ? (write ? 'Checked filesystem command inside writable scope' : 'Routine read-only shell inspection') :
      (reviewEffect || legacyModel ? 'Bounded operation requires independent review' : 'Shell mutation requires approval in this profile'),
    shell: !guarded && stages.length === 1 ? { program, flags, tier: legacyModel || reviewEffect ? 'model' as const : 'auto' as const, grantable: true, context, reviewEffect } : undefined,
  };
}
export function evaluate(call: Call, config: Config, env: Environment, hardOverride = false): Evaluation {
  const result = evaluateInternal(call, config, env, hardOverride);
  // Bind grants/advice to the effective scope and invariant flags as well as file/policy state.
  return { ...result, fingerprint: hash(stable(result)) };
}
function evaluateInternal(call: Call, config: Config, env: Environment, hardOverride = false): Evaluation {
  const key = hash(stable({ call, cwd: env.cwd }));
  const out: Evaluation = { decision: 'SMART_ASK', reason: 'Unknown tool effects require operation-specific review', key, resources: [], protected: false, opaque: true, outside: true, technical: false, fingerprint: '', persistent: false, ruleKey: key };
  try {
    let readOnly = call.tool === 'read';
    const file = ['read', 'write', 'edit'].includes(call.tool);
    const write = ['write', 'edit'].includes(call.tool);
    if (file) {
      if (typeof call.input.path !== 'string') throw new Error('Missing file path');
      const path = canonical(call.input.path, env);
      const lexical = resolve(expand(call.input.path, env));
      out.resources = [path]; out.opaque = false; out.outside = false;
      out.protected = write && (protectedMutation(path, env) || protectedMutation(lexical, env));
      if (multipleLinks(path)) throw new Error('Multiply linked file cannot be authorized reliably');
      // Restrict special files; pipes/devices must not hang or affect the host through file tools.
      out.fingerprint = hash(stable([path, stamp(path), lexical, stamp(lexical), config]));
      if (sensitive(path) || sensitive(lexical)) { out.decision = 'SMART_DENY'; out.reason = 'Sensitive resource'; }
      else { out.decision = 'SMART_ALLOW'; out.reason = write ? 'Ordinary file mutation' : 'Read-only file inspection'; }
      if (write) out.outside = outsideWritable(path, lexical, config, env);
    } else if (call.tool === 'codemode' && config.profile === 'yolo' && env.codemodeNested && Object.keys(call.input).length === 1 && isToolOnlyScript(call.input.code)) {
      // Only the dispatcher is authorized. Each nested call still passes through this policy.
      Object.assign(out, { decision: 'SMART_ALLOW', reason: 'Literal Codemode wrapper; each nested operation is checked separately', opaque: false, outside: false, fingerprint: hash(stable([config, env.codemodeNested])) });
    } else {
      let context = '';
      let stamps: string[] = [];
      if (call.tool === 'bash') {
        if (typeof call.input.command !== 'string') throw new Error('Missing shell command');
        const command = call.input.command;
        const ctx = shellContext(env); context = ctx.digest;
        out.ruleKey = hash(stable({ call, cwd: env.cwd, shell: ctx.digest }));
        const routine = ctx.safe ? routineShell(command, config, env, ctx.digest) : undefined;
        if (routine) {
          readOnly = !routine.write;
          stamps = routine.stamps;
          Object.assign(out, { decision: routine.auto ? 'SMART_ALLOW' : 'SMART_ASK', reason: routine.reason,
            resources: routine.resources, opaque: routine.guarded, outside: routine.outside, protected: routine.protectedWrite, shell: routine.shell });
        } else {
          const risk = shellRisk(command); out.decision = risk.decision; out.reason = risk.reason;
          const parsed = analyzeShell(command);
          // Failed routine validation must not fall through to a reusable exact grant.
          if (parsed.simple && parsed.routine) out.reason = 'Routine shell command has paths or settings that require review';
          // New literal-double-quote support is for checked operations, not wider exact grants.
          else if (!risk.fresh && parsed.simple && !command.includes('"') && ctx.safe && out.decision === 'SMART_ASK') {
            const [program, ...args] = parsed.argv;
            const root = canonical(env.cwd, env);
            const scoped = (raw: string) => {
              try {
                const p = canonical(raw, env); const lexical = resolve(expand(raw, env));
                return inside(p, root) && inside(lexical, root) && !sensitive(p) && !sensitive(lexical) && !protectedMutation(p, env) && !protectedMutation(lexical, env) && !multipleLinks(p) ? p : undefined;
              } catch { return undefined; }
            };
            const grantable = !UNGRANTABLE.has(program) && !(INTERPRETERS.test(program) && args.some(a => INLINE_CODE.has(a) || /^--?(?:eval|exec|print|command)=/.test(a)));
            const resolved = args.map(a => pathLike(a, env)).filter((p): p is string => p !== undefined).map(scoped);
            if (grantable && resolved.every(Boolean)) {
              out.opaque = false; out.outside = false; out.resources = resolved as string[];
              out.reason = risk.reason + '. Exact simple command: reviewable, but its effects are not sandboxed or proven';
              out.shell = { program, flags: [], grantable: true, context: ctx.digest };
            }
          }
        }
      }
      // The shell digest stands in for the inherited environment; never hash the full environment.
      out.fingerprint = hash(stable([call, config, { ...env, shellEnv: null }, context, stamps]));
    }
    if (out.decision === 'HARD_DENY') {
      if (!hardOverride) return out;
      out.decision = 'SMART_DENY'; out.reason = 'Hard veto explicitly disabled; underlying destructive operation still requires authorization';
    }
    // Manual DENY remains effective on protected config. No other permission may auto-authorize it.
    const matches = config.rules.filter(r => (r.tool === '*' || r.tool === call.tool) && (!r.key || r.key === key || r.key === out.ruleKey) && (!r.path || out.resources.some(p => inside(p, canonical(r.path!, env)))));
    // A persistent allow must carry the exact rule key (for shell: command, cwd and shell environment digest).
    const allowRule = matches.some(r => r.action === 'ALWAYS_ALLOW' && r.key === out.ruleKey);
    if (matches.some(r => r.action === 'ALWAYS_DENY')) { out.decision = 'SMART_DENY'; out.reason = 'Manual ALWAYS_DENY'; return { ...out, technical: true }; }
    if (config.profile === 'read-only' && !readOnly) return { ...out, decision: 'SMART_DENY', technical: true, reason: 'Read-only profile blocks writes and operations with unverified effects' };
    if (out.protected) { out.decision = 'SMART_ASK'; out.reason = 'Protected Pi configuration or agent instructions: fresh approval of this exact modification is mandatory'; return out; }
    if (matches.some(r => r.action === 'ALWAYS_ASK')) { out.decision = 'SMART_ASK'; out.reason = 'Manual ALWAYS_ASK'; return out; }
    // An opaque tool might modify Pi config or bypass writable scope. Never reuse permissions for it.
    if (out.opaque) return out;
    if (out.outside) {
      if (out.decision !== 'SMART_DENY') out.decision = 'SMART_ASK';
      out.reason = 'Outside writable scope or explicitly read-only; exact operation approval required'; return out;
    }
    if (config.profile === 'manual') {
      if (out.decision === 'SMART_ALLOW') { out.decision = 'SMART_ASK'; out.reason = 'Manual profile requires fresh approval'; }
      return out;
    }
    out.persistent = out.decision !== 'SMART_DENY' && (call.tool !== 'bash' || out.shell?.grantable === true);
    if (allowRule) { out.decision = 'SMART_ALLOW'; out.reason = 'Exact manual operation rule within authorized scope'; }
    else if (!config.smart && out.decision === 'SMART_ALLOW') { out.decision = 'SMART_ASK'; out.reason = 'Smart auto-approval disabled (enforcement remains active)'; }
    return out;
  } catch {
    return { ...out, decision: 'SMART_DENY', technical: true, reason: 'Security validation failed: invalid, ambiguous, inaccessible, or multiply linked path/arguments' };
  }
}
