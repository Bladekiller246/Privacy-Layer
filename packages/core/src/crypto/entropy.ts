/**
 * Entropy sourcing for key generation — defence against the failure mode that
 * destroyed 1,800 BTC of Coldcard wallets in July 2026.
 *
 * WHAT HAPPENED THERE, precisely, because the precision is the whole point:
 * Coinkite's firmware v4.0.0 (March 2021) generated seeds from a weak software
 * PRNG instead of the hardware TRNG that was sitting right there on the board.
 * The TRNG was not broken. It was simply no longer on the code path. Every seed
 * it produced was a well-formed key, every signature verified, every test
 * passed, and the entropy space collapsed to ~2^40 — brute-forceable offline,
 * with no malware and no physical access. It went unnoticed for five years and
 * then drained 7,300 addresses in under an hour.
 *
 * THE LESSON THIS MODULE ENCODES: you cannot detect that failure by examining
 * the output. A PRNG seeded with 40 bits produces output that passes every
 * statistical test there is; the weakness lives in the seed space, which is
 * invisible downstream. Health tests catch a source that is DEAD, never one
 * that is merely SMALL. So the defences here are structural instead:
 *
 *   1. MIX INDEPENDENT SOURCES. The seed is derived from every registered
 *      source at once. If any single one is sound, the result is sound — so
 *      one path silently degrading, which is exactly what happened to
 *      Coldcard, cannot reduce the entropy of the key.
 *   2. FAIL CLOSED. Fewer than two sources, a source that throws, a source
 *      that returns the wrong length, an obviously dead source — all refuse to
 *      produce a key rather than quietly producing a weak one. A missing
 *      generator must be a crash, never a downgrade.
 *   3. ASSERT THE CODE PATH. `collectSeed` is deterministic given its sources,
 *      so a known-answer test can pin the fact that key material comes from
 *      the declared sources and nothing else. That test is what would have
 *      failed CI in March 2021.
 *
 * Platforms add sources rather than replacing them: a React Native build
 * registers a StrongBox/Secure-Enclave source, and it is MIXED WITH the OS
 * CSPRNG rather than trusted alone. Note that React Native has no
 * `node:crypto`, so a wallet build that forgets to register a real source gets
 * an exception here — not a polyfilled `Math.random`.
 */
import { createHash, randomBytes as nodeRandomBytes, webcrypto } from "node:crypto";

export interface EntropySource {
  /** stable identifier, used in error messages and mixing domain separation */
  readonly name: string;
  /** MUST return exactly `n` cryptographically random bytes, or throw */
  bytes(n: number): Uint8Array;
}

/**
 * Node's OpenSSL-backed CSPRNG.
 */
export const nodeCsprngSource: EntropySource = {
  name: "node:crypto/randomBytes",
  bytes: (n) => new Uint8Array(nodeRandomBytes(n)),
};

/**
 * WebCrypto's generator. On Node this shares OpenSSL underneath, so it is not
 * a fully independent source *here* — but it is a distinct API and code path,
 * and on every other platform (browser, React Native with a real polyfill) it
 * is a genuinely separate implementation. Mixing it costs nothing and removes
 * a single point of failure the day this code runs somewhere other than Node.
 */
export const webCryptoSource: EntropySource = {
  name: "webcrypto/getRandomValues",
  bytes: (n) => {
    const out = new Uint8Array(n);
    webcrypto.getRandomValues(out);
    return out;
  },
};

const defaultSources: EntropySource[] = [nodeCsprngSource, webCryptoSource];
let sources: EntropySource[] = [...defaultSources];

/** Minimum sources required to produce key material. Never lower this. */
export const MIN_ENTROPY_SOURCES = 2;

/**
 * Add a platform source — a hardware TRNG, a Secure Enclave, an HSM. It is
 * MIXED WITH the existing sources, never substituted for them: "we have good
 * hardware" is precisely what Coldcard could say the whole time.
 */
export function registerEntropySource(source: EntropySource): void {
  if (sources.some((s) => s.name === source.name)) {
    throw new Error(`entropy source '${source.name}' is already registered`);
  }
  sources.push(source);
}

/** The sources key generation will consume, in mixing order. */
export function listEntropySources(): readonly EntropySource[] {
  return [...sources];
}

/** Restore the platform defaults. Intended for tests. */
export function resetEntropySources(): void {
  sources = [...defaultSources];
}

/**
 * Reject a source that is visibly dead.
 *
 * Deliberately narrow, and worth stating what it does NOT do: this catches a
 * source that is stuck, unplugged or returning a constant. It cannot catch a
 * source with a small seed space — no output test can. The mixing in
 * `collectSeed` is what defends against that; this only stops us folding in
 * bytes we can prove are worthless.
 */
function assertSourceOutput(source: EntropySource, out: Uint8Array, n: number): void {
  if (!(out instanceof Uint8Array)) {
    throw new Error(`entropy source '${source.name}' did not return bytes`);
  }
  if (out.length !== n) {
    throw new Error(`entropy source '${source.name}' returned ${out.length} bytes, expected ${n}`);
  }
  const first = out[0];
  if (out.every((b) => b === first)) {
    throw new Error(
      `entropy source '${source.name}' returned ${n} identical bytes — treating a stuck source as fatal, not as randomness`,
    );
  }
}

/**
 * Derive `n` bytes of key material by mixing every registered source.
 *
 * Mixing is SHA-256 over a length-prefixed, name-tagged concatenation of all
 * source outputs, extended by counter when n exceeds the digest size. Hashing
 * rather than XOR: XOR is also sound against an *independent* weak source, but
 * a hash keeps the construction safe if two sources are correlated rather than
 * independent (e.g. a polyfill that quietly delegates to the same underlying
 * generator), which is a realistic mistake on mobile.
 *
 * `sourcesOverride` exists so tests can pin behaviour with deterministic
 * sources; the same minimum-count and health rules still apply to it.
 */
export function collectSeed(n: number, sourcesOverride?: readonly EntropySource[]): Uint8Array {
  const active = sourcesOverride ?? sources;
  if (active.length < MIN_ENTROPY_SOURCES) {
    throw new Error(
      `refusing to generate key material from ${active.length} entropy source(s); ` +
        `at least ${MIN_ENTROPY_SOURCES} are required so a single failed source cannot weaken a key`,
    );
  }

  // Always draw at least a full 256-bit block from each source, whatever the
  // caller asked for. Two reasons, both learned from the test suite: a
  // short draw makes the stuck-source check meaningless (one byte is
  // trivially "all identical"), and there is no reason for a 16-byte salt to
  // be mixed from less material than a 32-byte key.
  const draw = Math.max(n, 32);
  const parts: Uint8Array[] = [];
  const seen = new Map<string, string>();
  for (const source of active) {
    let out: Uint8Array;
    try {
      out = source.bytes(draw);
    } catch (e) {
      // A source that throws is a hard failure: continuing would silently
      // reduce the number of sources the key actually depends on.
      throw new Error(`entropy source '${source.name}' failed: ${(e as Error).message}`);
    }
    assertSourceOutput(source, out, draw);

    // Two sources returning identical bytes are one source wearing two hats.
    const fingerprint = Buffer.from(out).toString("hex");
    const duplicateOf = seen.get(fingerprint);
    if (duplicateOf) {
      throw new Error(
        `entropy sources '${duplicateOf}' and '${source.name}' returned identical bytes — ` +
          `they are not independent, so mixing them provides no additional entropy`,
      );
    }
    seen.set(fingerprint, source.name);

    const tag = Buffer.from(`${source.name}:${out.length}:`, "utf8");
    parts.push(new Uint8Array(tag), out);
  }

  const material = Buffer.concat(parts.map((p) => Buffer.from(p)));
  const out = new Uint8Array(n);
  let offset = 0;
  let counter = 0;
  while (offset < n) {
    const block = createHash("sha256")
      .update("privacylayer/entropy/v1")
      .update(Buffer.from([counter]))
      .update(material)
      .digest();
    const take = Math.min(block.length, n - offset);
    out.set(block.subarray(0, take), offset);
    offset += take;
    counter += 1;
  }
  return out;
}
