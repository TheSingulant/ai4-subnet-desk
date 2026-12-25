import { createHash } from "node:crypto";
import { canonicalJson } from "./canonical.ts";

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function sha256Json(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

export const ZERO_HASH = "0".repeat(64);
