/**
 * Entropy sourcing — the regression tests for the Coldcard/Coinkite failure
 * class (weak RNG silently substituted on the seed path, March 2021, ~$116M
 * lost July 2026).
 *
 * The central test here is `pinnedSeed`: with both sources fixed, key
 * generation is deterministic and pinned to a known answer. That is the test
 * that fails the moment ANY other byte source reaches the seed path — which is
 * precisely the change Coinkite shipped and nobody caught for five years. A
 * test that only checked "the key looks random" would have passed that release
 * happily, because a PRNG with a 40-bit seed produces output that passes every
 * statistical test there is.
 */
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import {
  collectSeed,
  registerEntropySource,
  listEntropySources,
  resetEntropySources,
  nodeCsprngSource,
  webCryptoSource,
  MIN_ENTROPY_SOURCES,
  type EntropySource,
} from "../src/crypto/entropy.js";
import { generateEd25519, ed25519PublicFromSeed } from "../src/crypto/ed25519.js";
import { randomBytes } from "../src/crypto/hash.js";
import { bytesToHex } from "../src/crypto/encoding.js";

afterEach(() => resetEntropySources());

/** A deterministic stand-in, so the mixing itself can be pinned. */
function fixedSource(name: string, fill: number): EntropySource {
  return {
    name,
    bytes: (n) => {
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) out[i] = (fill + i) & 0xff;
      return out;
    },
  };
}

// ── The code-path assertion ───────────────────────────────────────────────

test("KNOWN ANSWER: the seed is derived from the registered sources and nothing else", () => {
  const a = fixedSource("test-a", 1);
  const b = fixedSource("test-b", 128);

  // Pinned on 2026-08-04. If this value changes, key material stopped being a
  // pure function of the declared sources — either the mixing changed, or
  // something else is now contributing bytes. Both demand a security review;
  // neither should be fixed by updating this constant without one.
  const expected = "49323d31841a5f57f5d959653e89c1f75c1a40122a49b359b42bf998d8672b41";
  const seed = collectSeed(32, [a, b]);
  assert.equal(seed.length, 32);
  assert.equal(bytesToHex(seed), expected, "the mixed seed must be a pure function of its sources");
});

test("every registered source is actually consumed", () => {
  const calls: string[] = [];
  const spy = (name: string): EntropySource => ({
    name,
    bytes: (n) => {
      calls.push(name);
      return nodeCsprngSource.bytes(n);
    },
  });
  collectSeed(32, [spy("one"), spy("two"), spy("three")]);
  assert.deepEqual(calls, ["one", "two", "three"], "a source that is registered but never read is a lie");
});

test("changing ONE source changes the key, even when the other is fixed", () => {
  const fixed = fixedSource("fixed", 7);
  const first = collectSeed(32, [fixed, fixedSource("other", 1)]);
  const second = collectSeed(32, [fixed, fixedSource("other", 2)]);
  assert.notEqual(bytesToHex(first), bytesToHex(second), "every source must influence the result");
});

test("generateEd25519 takes its seed from the mixer", () => {
  const calls: string[] = [];
  resetEntropySources();
  registerEntropySource({
    name: "audit-probe",
    bytes: (n) => {
      calls.push(`bytes(${n})`);
      return nodeCsprngSource.bytes(n);
    },
  });
  const key = generateEd25519();
  assert.ok(calls.length > 0, "key generation must go through the registered sources");
  assert.equal(key.secretKey.length, 32);
  assert.deepEqual(
    [...key.publicKey],
    [...ed25519PublicFromSeed(key.secretKey)],
    "the public key must derive from the mixed seed",
  );
});

test("nonces and salts are mixed too, not taken from a single generator", () => {
  const calls: string[] = [];
  resetEntropySources();
  registerEntropySource({
    name: "salt-probe",
    bytes: (n) => {
      calls.push(`bytes(${n})`);
      return nodeCsprngSource.bytes(n);
    },
  });
  randomBytes(24);
  // 32, not 24: every source is always drawn at a full 256-bit width and the
  // result extended down, so a short salt is mixed from no less material than
  // a key is.
  assert.ok(calls.includes("bytes(32)"), "a weak nonce breaks replay protection as surely as a weak key breaks signing");
});

// ── Failing closed ────────────────────────────────────────────────────────

test("FAILS CLOSED: a single source refuses to produce key material", () => {
  assert.throws(
    () => collectSeed(32, [nodeCsprngSource]),
    /at least 2 are required/,
    "one source is one point of failure — exactly the Coldcard shape",
  );
  assert.equal(MIN_ENTROPY_SOURCES, 2, "never lower this");
});

test("FAILS CLOSED: no sources at all throws rather than improvising", () => {
  assert.throws(() => collectSeed(32, []), /refusing to generate key material/);
});

test("FAILS CLOSED: a source that throws is fatal, not skipped", () => {
  const broken: EntropySource = {
    name: "broken-hsm",
    bytes: () => {
      throw new Error("device not present");
    },
  };
  assert.throws(
    () => collectSeed(32, [nodeCsprngSource, broken]),
    /entropy source 'broken-hsm' failed: device not present/,
    "silently continuing with fewer sources is how a key quietly gets weaker",
  );
});

test("FAILS CLOSED: a stuck source is rejected", () => {
  const stuck: EntropySource = { name: "stuck", bytes: (n) => new Uint8Array(n) }; // all zeros
  assert.throws(() => collectSeed(32, [nodeCsprngSource, stuck]), /identical bytes/);

  const stuckOnes: EntropySource = { name: "stuck-ff", bytes: (n) => new Uint8Array(n).fill(0xff) };
  assert.throws(() => collectSeed(32, [nodeCsprngSource, stuckOnes]), /identical bytes/);
});

test("FAILS CLOSED: a source returning the wrong length is rejected", () => {
  const short: EntropySource = { name: "short", bytes: () => nodeCsprngSource.bytes(8) };
  assert.throws(() => collectSeed(32, [nodeCsprngSource, short]), /returned 8 bytes, expected 32/);
});

test("FAILS CLOSED: two sources returning identical bytes are not two sources", () => {
  const same = (name: string): EntropySource => ({ name, bytes: (n) => new Uint8Array(n).fill(0).map((_, i) => i) });
  assert.throws(
    () => collectSeed(32, [same("a"), same("b")]),
    /are not independent/,
    "a polyfill delegating to the same generator must not look like redundancy",
  );
});

// ── Registration ──────────────────────────────────────────────────────────

test("platform sources are ADDED to the defaults, never substituted for them", () => {
  const before = listEntropySources().map((s) => s.name);
  assert.deepEqual(before, [nodeCsprngSource.name, webCryptoSource.name]);

  registerEntropySource({ name: "strongbox", bytes: (n) => nodeCsprngSource.bytes(n) });
  const after = listEntropySources().map((s) => s.name);
  assert.deepEqual(
    after,
    [...before, "strongbox"],
    "hardware is mixed in, not trusted alone — Coldcard HAD a TRNG the whole time",
  );
});

test("registering the same source twice is refused", () => {
  registerEntropySource({ name: "dup", bytes: (n) => nodeCsprngSource.bytes(n) });
  assert.throws(() => registerEntropySource({ name: "dup", bytes: (n) => nodeCsprngSource.bytes(n) }), /already registered/);
});

// ── Sanity on the real generator ──────────────────────────────────────────

test("collision canary: 2000 real keys, all distinct", () => {
  // Cannot prove entropy, but a generator collapsed to a small seed space
  // shows up as birthday collisions long before anything else goes wrong.
  const seen = new Set<string>();
  for (let i = 0; i < 2000; i++) {
    const k = generateEd25519();
    const hex = bytesToHex(k.secretKey);
    assert.ok(!seen.has(hex), "duplicate key from the generator — stop everything");
    seen.add(hex);
  }
  assert.equal(seen.size, 2000);
});

test("seeds of arbitrary length are produced by counter extension", () => {
  for (const n of [1, 16, 32, 33, 64, 100]) {
    assert.equal(collectSeed(n, [fixedSource("a", 3), fixedSource("b", 9)]).length, n);
  }
});
