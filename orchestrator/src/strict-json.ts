/** Strict JSON for a security boundary: one reading only. `JSON.parse` keeps the LAST of two
 * equal keys while another parser may keep the first; a value checked here and read otherwise
 * there is a bypass. This parser refuses, at any depth:
 *  - a duplicate key (compared after unescaping: `"model"` and `"\u006dodel"` are the same key);
 *  - an unpaired UTF-16 surrogate escape (`"\ud800"`), which other parsers replace or reject;
 *  - anything outside RFC 8259 (comments, trailing commas, NaN, leading zeros, control characters);
 *  - nesting deeper than STRICT_JSON_MAX_DEPTH.
 * Invalid UTF-8 never reaches it: callers decode with `TextDecoder('utf-8', { fatal: true })`. */

/** PROPOSED structural bound (not an owner value): deep enough for chat/tool schemas, small
 * enough that recursion cannot exhaust the stack. */
export const STRICT_JSON_MAX_DEPTH = 64;

export class StrictJsonError extends Error {
  constructor(message: string) { super(message); this.name = 'StrictJsonError'; }
}

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

export function parseStrictJson(text: string, maxDepth = STRICT_JSON_MAX_DEPTH): unknown {
  let i = 0;
  const fail = (why: string): never => { throw new StrictJsonError(`${why} at ${i}`); };
  const ws = () => { while (i < text.length) { const c = text.charCodeAt(i); if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++; else break; } };
  const hex4 = (): number => {
    const h = text.slice(i, i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) fail('bad \\u escape');
    i += 4;
    return parseInt(h, 16);
  };
  const str = (): string => {
    i++; // opening quote
    let out = '';
    for (;;) {
      if (i >= text.length) fail('unterminated string');
      const c = text.charCodeAt(i);
      if (c === 0x22) { i++; return out; }
      if (c < 0x20) fail('control character in string');
      if (c >= 0xd800 && c <= 0xdfff) {
        // A raw surrogate in the decoded text: only a complete pair is a character.
        const next = text.charCodeAt(i + 1);
        if (c > 0xdbff || !(next >= 0xdc00 && next <= 0xdfff)) fail('unpaired surrogate');
        out += text[i]! + text[i + 1]!; i += 2; continue;
      }
      if (c !== 0x5c) { out += text[i]; i++; continue; }
      i++;
      const e = text[i];
      i++;
      switch (e) {
        case '"': out += '"'; break; case '\\': out += '\\'; break; case '/': out += '/'; break;
        case 'b': out += '\b'; break; case 'f': out += '\f'; break; case 'n': out += '\n'; break;
        case 'r': out += '\r'; break; case 't': out += '\t'; break;
        case 'u': {
          const u = hex4();
          if (u >= 0xd800 && u <= 0xdbff) {
            if (text[i] !== '\\' || text[i + 1] !== 'u') fail('unpaired surrogate escape');
            i += 2;
            const low = hex4();
            if (low < 0xdc00 || low > 0xdfff) fail('unpaired surrogate escape');
            out += String.fromCharCode(u, low);
          } else if (u >= 0xdc00 && u <= 0xdfff) fail('unpaired surrogate escape');
          else out += String.fromCharCode(u);
          break;
        }
        default: fail('bad escape');
      }
    }
  };
  const value = (depth: number): unknown => {
    if (depth > maxDepth) fail('nesting too deep');
    ws();
    const c = text[i];
    if (c === '{') {
      i++;
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      ws();
      if (text[i] === '}') { i++; return obj; }
      for (;;) {
        ws();
        if (text[i] !== '"') fail('expected key');
        const key = str();
        if (seen.has(key)) fail(`duplicate key ${JSON.stringify(key).slice(0, 80)}`);
        seen.add(key);
        ws();
        if (text[i] !== ':') fail('expected a colon');
        i++;
        const v = value(depth + 1);
        // defineProperty: `__proto__` is an ordinary key here, never the prototype.
        Object.defineProperty(obj, key, { value: v, enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return obj; }
        fail('expected a comma or a closing brace');
      }
    }
    if (c === '[') {
      i++;
      const arr: unknown[] = [];
      ws();
      if (text[i] === ']') { i++; return arr; }
      for (;;) {
        arr.push(value(depth + 1));
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return arr; }
        fail('expected a comma or a closing bracket');
      }
    }
    if (c === '"') return str();
    if (text.startsWith('true', i)) { i += 4; return true; }
    if (text.startsWith('false', i)) { i += 5; return false; }
    if (text.startsWith('null', i)) { i += 4; return null; }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m || m[0] === '') fail('unexpected token');
    i += m![0].length;
    const n = Number(m![0]);
    if (!Number.isFinite(n)) fail('number out of range');
    return n;
  };
  const result = value(0);
  ws();
  if (i !== text.length) fail('trailing data');
  return result;
}

/** UTF-8 bytes → strict JSON. Malformed UTF-8 is refused, not replaced. */
export function parseStrictJsonBytes(bytes: Uint8Array): unknown {
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { throw new StrictJsonError('invalid UTF-8'); }
  if (text.charCodeAt(0) === 0xfeff) throw new StrictJsonError('byte order mark');
  return parseStrictJson(text);
}
