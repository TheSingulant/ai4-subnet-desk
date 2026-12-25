// Secret redaction for anything that is logged or shown.

const PATTERNS: [RegExp, string][] = [
  [/\b(sk|cpk|pk|rk)[-_][A-Za-z0-9_\-]{8,}/g, "[REDACTED_KEY]"],
  [/\bBearer\s+[A-Za-z0-9._\-\/=+]{8,}/gi, "Bearer [REDACTED]"],
  [/\b(api[_-]?key|token|secret|password|authorization)\b(\s*[:=]\s*|\s+)["']?[A-Za-z0-9._\-\/=+]{8,}["']?/gi, "$1$2[REDACTED]"],
  [/0x[0-9a-fA-F]{64}/g, "[REDACTED_HEX_SECRET]"],
  [/\b[a-z]+(\s+[a-z]+){11,23}\b(?=[^]*\bmnemonic\b)/g, "[REDACTED_MNEMONIC]"],
];

export function redactText(text: string): string {
  let out = text;
  for (const [re, rep] of PATTERNS) out = out.replace(re, rep);
  return out;
}

export function redactDeep<T>(value: T): T {
  if (typeof value === "string") return redactText(value) as unknown as T;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v)) as unknown as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/^(api[_-]?key|token|secret|password|authorization|private[_-]?key|seed|mnemonic)$/i.test(k) && typeof v === "string") out[k] = "[REDACTED]";
      else out[k] = redactDeep(v);
    }
    return out as T;
  }
  return value;
}

export function containsSecret(text: string): boolean {
  return redactText(text) !== text;
}
