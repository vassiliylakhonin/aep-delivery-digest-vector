// RFC 8785 JCS canonicalization with the AEP NFC addition (spec 4.1 / vectors README).
// Keys sorted by UTF-16 code units (v8 default string sort), integers only, no whitespace.
export function jcs(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isInteger(value)) throw new Error('non-integer number in hash input: ' + value);
    return String(value);
  }
  if (t === 'string') return JSON.stringify(value.normalize('NFC'));
  if (Array.isArray(value)) return '[' + value.map(jcs).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(value).sort((a, b) => {
      const an = a.normalize('NFC'), bn = b.normalize('NFC');
      return an < bn ? -1 : an > bn ? 1 : 0;
    });
    return '{' + keys.map(k => JSON.stringify(k.normalize('NFC')) + ':' + jcs(value[k])).join(',') + '}';
  }
  throw new Error('unsupported type: ' + t);
}
