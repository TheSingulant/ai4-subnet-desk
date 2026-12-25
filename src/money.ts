// All money is kept as integer micro-dollars (1 USD = 1,000,000 micros) so caps never drift.

export function usdToMicros(usd: number | string): number {
  const n = typeof usd === "string" ? Number(usd) : usd;
  if (!Number.isFinite(n) || n < 0) throw new Error("bad usd amount: " + String(usd));
  return Math.round(n * 1_000_000);
}

export function microsToUsd(micros: number): number {
  return Math.round(micros) / 1_000_000;
}

export function fmtUsd(micros: number): string {
  const usd = micros / 1_000_000;
  return "$" + (usd >= 0.01 || usd === 0 ? usd.toFixed(2) : usd.toFixed(6).replace(/0+$/, ""));
}
