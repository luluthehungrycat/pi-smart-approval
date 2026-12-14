// Recognize only literal calls through Pi's nested tool pipeline. This is not a JS
// parser: any other expression, dynamic lookup, or host API requires parent review.
export function isToolOnlyScript(source: unknown): boolean {
  if (typeof source !== 'string' || source.length > 12000) return false;
  let at = 0;
  const ws = /[ \t\r\n]*/y;
  function token(re: RegExp): string | undefined {
    ws.lastIndex = at;
    ws.exec(source as string);
    re.lastIndex = ws.lastIndex;
    const match = re.exec(source as string);
    if (!match) return;
    at = re.lastIndex;
    return match[0];
  }
  function list(item: () => boolean, end: RegExp): boolean {
    if (token(end)) return true;
    while (item()) {
      if (token(end)) return true;
      if (!token(/,/y)) return false;
      if (token(end)) return true;
    }
    return false;
  }
  function object(depth: number): boolean {
    return depth <= 12 && list(() => {
      const key = token(/(?:[A-Za-z][A-Za-z0-9_]*|"[A-Za-z][A-Za-z0-9_]*"|'[A-Za-z][A-Za-z0-9_]*')/y);
      return !!key && !!token(/:/y) && literal(depth + 1);
    }, /\}/y);
  }
  function literal(depth: number): boolean {
    if (depth > 12) return false;
    if (token(/\{/y)) return object(depth);
    if (token(/\[/y)) return list(() => literal(depth + 1), /\]/y);
    return !!token(/(?:"(?:[^"\\\r\n\u2028\u2029]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"|'(?:[^'\\\r\n\u2028\u2029]|\\['\\/bfnrt]|\\u[0-9a-fA-F]{4})*'|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?|true\b|false\b|null\b)/y);
  }
  const tool = () => !!token(/tools\.(?:read|bash|write|edit)\(/y) && !!token(/\{/y) && object(0) && !!token(/\)/y);
  const output = !!token(/text\(/y);
  if (!output && !token(/return(?=[ \t])/y)) return false;
  if (!token(/await\b/y)) return false;
  if (token(/Promise\.all(?:Settled)?\(/y)) {
    if (!token(/\[/y) || !list(tool, /\]/y) || !token(/\)/y)) return false;
  } else if (!tool()) return false;
  if (output && !token(/\)/y)) return false;
  token(/;/y);
  return at === source.length || /^[ \t\r\n]*$/.test(source.slice(at));
}
