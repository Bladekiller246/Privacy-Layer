/**
 * JCS-style deterministic JSON canonicalization (RFC 8785 flavour).
 *
 * Object keys are sorted by UTF-16 code unit (the default of Array.sort, which
 * RFC 8785 also mandates), values are serialized with no insignificant
 * whitespace, and `undefined` members are dropped. This gives a stable byte
 * string to hash and sign — the same document always canonicalizes identically,
 * which is what makes signature verification deterministic.
 */
export type Json =
  | null
  | boolean
  | number
  | string
  | Json[]
  | { [key: string]: Json | undefined };

export function canonicalize(value: Json): string {
  if (value === null) return "null";

  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new Error("cannot canonicalize non-finite number");
    }
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalize(v as Json)).join(",") + "]";
  }

  if (t === "object") {
    const obj = value as { [key: string]: Json | undefined };
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const members = keys.map(
      (k) => JSON.stringify(k) + ":" + canonicalize(obj[k] as Json),
    );
    return "{" + members.join(",") + "}";
  }

  throw new Error(`cannot canonicalize value of type ${t}`);
}
