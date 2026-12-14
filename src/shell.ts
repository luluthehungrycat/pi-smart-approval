export type RoutineTier = 'auto' | 'model';

export interface ShellAnalysis {
  simple: boolean;
  argv: string[];
  routine?: RoutineTier;
  access?: 'metadata' | 'contents' | 'write' | 'copy';
  paths: string[];
  reason: string;
}

const pathOperand = (word: string): boolean => word !== '' && !word.startsWith('-') && !word.startsWith('@') && !word.startsWith('~');

function routineFor(argv: string[], piped: boolean): Omit<ShellAnalysis, 'simple' | 'argv'> {
  const [program, ...args] = argv;
  const unknown = { paths: [], reason: 'Command or arguments are outside the routine grammar.' };
  const auto = (paths: string[] = [], access: ShellAnalysis['access'] = 'metadata') => ({ routine: 'auto' as const, paths, access, reason: 'Matches the routine grammar.' });
  const allPaths = (xs: string[]) => xs.length > 0 && xs.every(pathOperand);
  const operands = (flags: RegExp) => {
    let i = 0;
    while (i < args.length && args[i] !== '--' && args[i].startsWith('-')) {
      if (!flags.test(args[i++])) return undefined;
    }
    if (args[i] === '--') i++;
    const paths = args.slice(i);
    return paths.every(pathOperand) ? paths : undefined;
  };

  if (program === 'pwd') return args.length === 0 || args.length === 1 && /^-[LP]$/.test(args[0]) ? auto() : unknown;
  if (['true', 'whoami', 'date'].includes(program)) return args.length === 0 ? auto() : unknown;
  if (program === 'echo') return auto();
  if (program === 'uname') return args.every(x => /^-[asnrvmpio]+$/.test(x)) ? auto() : unknown;
  if (program === 'ls' || program === 'du' || program === 'stat') {
    const paths = operands(program === 'ls' ? /^-[1aAlhRtrSdFp]+$/ : program === 'du' ? /^-[shca]+$/ : /^$/);
    return paths && (program !== 'stat' || paths.length) ? auto(paths.length ? paths : ['.']) : unknown;
  }
  if (program === 'uniq') {
    const paths = operands(/^-[cdiu]+$/);
    // uniq writes its second operand.
    return paths && (paths.length === 1 || piped && paths.length === 0) ? auto(paths, 'contents') : unknown;
  }
  if (program === 'sed' && args[0] === '-n' && /^[0-9]+(?:,[0-9]+)?p$/.test(args[1] ?? '')) {
    const paths = args.slice(2);
    return allPaths(paths) || piped && paths.length === 0 ? auto(paths, 'contents') : unknown;
  }
  if (program === 'cat' || program === 'wc' || program === 'file') {
    const paths = operands(program === 'cat' ? /^-[nbAEsvT]+$/ : program === 'wc' ? /^-[lwcmL]+$/ : /^-b$/);
    return paths && (paths.length || piped && program !== 'file') ? auto(paths, 'contents') : unknown;
  }
  if (program === 'head' || program === 'tail') {
    const paths: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (paths.length) { paths.push(a); continue; }
      if (/^-[0-9]+$/.test(a) || /^-[nc][0-9]+$/.test(a)) continue;
      if (a === '-n' || a === '-c') {
        if (++i >= args.length || !/^[0-9]+$/.test(args[i])) return unknown;
        continue;
      }
      if (a === '--') { paths.push(...args.slice(i + 1)); break; }
      paths.push(a);
    }
    return allPaths(paths) || piped && paths.length === 0 ? auto(paths, 'contents') : unknown;
  }
  if (program === 'grep' || program === 'rg') {
    let i = 0;
    while (i < args.length && args[i] !== '-e' && args[i] !== '--' && args[i].startsWith('-')) {
      if (!(program === 'grep' ? /^-[inwlcHhvEFoqs]+$/ : /^-[inwlcHvFoqs]+$/).test(args[i]) && !(program === 'rg' && args[i] === '--no-config')) return unknown;
      i++;
    }
    // Without --, GNU grep can still parse options after the pattern. Reject option-looking paths.
    if (args[i] === '-e' || args[i] === '--') i++;
    if (i >= args.length) return unknown;
    const paths = args.slice(i + 1);
    // rg with no path can search the working tree instead of stdin. Require explicit files.
    return allPaths(paths) || program === 'grep' && piped && paths.length === 0 ? auto(paths, 'contents') : unknown;
  }
  if (program === 'find') {
    let i = 0;
    while (i < args.length && !args[i].startsWith('-') && !['!', '(', ')', ','].includes(args[i])) i++;
    const roots = args.slice(0, i);
    if (!allPaths(roots)) return unknown;
    while (i < args.length) {
      const pred = args[i++];
      if (['-name', '-iname', '-path', '-ipath'].includes(pred)) {
        if (i >= args.length) return unknown;
        i++;
      } else if (pred === '-type') {
        if (!['f', 'd', 'l'].includes(args[i++] ?? '')) return unknown;
      } else if (pred === '-maxdepth' || pred === '-mindepth') {
        if (!/^[0-9]+$/.test(args[i++] ?? '')) return unknown;
      } else if (pred !== '-print') return unknown;
    }
    return auto(roots);
  }
  if (program === 'diff') {
    const paths = operands(/^-[uqNwb]+$/);
    return paths?.length === 2 ? auto(paths, 'contents') : unknown;
  }
  // -n disallows overwrites; -T keeps the destination an exact path, never a directory operand.
  if (program === 'cp' && ['-nT', '-Tn'].includes(args[0])) {
    const paths = args.slice(args[1] === '--' ? 2 : 1);
    return paths.length === 2 && allPaths(paths) ? auto(paths, 'copy') : unknown;
  }
  if (program === 'mkdir' || program === 'touch') {
    const paths = operands(/^$/);
    return paths?.length ? auto(paths, 'write') : unknown;
  }
  return unknown;
}

export function analyzeShell(command: string): ShellAnalysis {
  const result = analyzeShellStages(command, false);
  return typeof result === 'string' ? { simple: false, argv: [], paths: [], reason: result } : result[0]!;
}

// Read-only composition is authorized only if every stage independently matches a routine grammar.
export function analyzeShellStages(command: string, composition = true): ShellAnalysis[] | string {
  if (typeof command !== 'string') return 'Command must be a string.';
  const trimmed = command.replace(/^[ \t]+|[ \t]+$/g, '');
  if (trimmed.length < 1 || trimmed.length > 2000) return 'Command length is outside 1..2000 characters.';
  if (/[^\x20-\x7e\t]/.test(trimmed)) return 'Command contains non-ASCII, control, or unsupported whitespace.';
  const stages: ShellAnalysis[] = [];
  let words: string[] = [], word = '', active = false, firstWordQuoted = false, piped = false;
  function flush() { if (active) { words.push(word); word = ''; active = false; } }
  function finish() {
    flush();
    if (!words.length || firstWordQuoted || !/^[a-z][a-z0-9._+-]{0,63}$/.test(words[0]!)) return false;
    stages.push({ simple: true, argv: words, ...routineFor(words, piped) });
    words = []; firstWordQuoted = false;
    return true;
  }
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed[i]!;
    if (c === ' ' || c === '\t') { flush(); continue; }
    if (composition && (c === ';' || c === '|' || c === '&')) {
      const doubled = c !== ';' && trimmed[i + 1] === c;
      if ((c === '&' && !doubled) || !finish()) return 'Unsupported shell operator or empty command.';
      piped = c === '|' && !doubled;
      if (doubled) i++;
      continue;
    }
    if (c === '"' || c === "'") {
      if (words.length === 0) firstWordQuoted = true;
      active = true;
      const end = trimmed.indexOf(c, i + 1);
      if (end < 0) return 'Unterminated quote.';
      const literal = trimmed.slice(i + 1, end);
      if (c === '"' && /[$`\\!]/.test(literal)) return 'Double quote contains expansion or escapes.';
      word += literal;
      i = end;
      continue;
    }
    if (!/[A-Za-z0-9_./=:,@%+-]/.test(c)) return 'Command contains shell syntax or unsupported characters.';
    active = true;
    word += c;
  }
  if (!finish()) return 'Program name must be an unquoted lowercase literal.';
  return stages;
}
