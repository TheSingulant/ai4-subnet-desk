// Environment helpers.

/** Treat blank or whitespace-only environment values as unset, so copying .env.example to .env keeps defaults. */
export function optionalEnv(value: string | undefined | null): string | undefined {
  if (value === undefined || value === null) return undefined;
  const t = String(value).trim();
  return t ? t : undefined;
}

/** Parse a non-negative USD amount from env, falling back when unset, blank or invalid. */
export function envUsd(value: string | undefined, fallback: number): number {
  const t = optionalEnv(value);
  if (t === undefined) return fallback;
  const n = Number(t);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export const DEFAULT_CHUTES_MODEL = "google/gemma-4-26B-A4B-it-TEE";
