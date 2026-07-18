import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ageGtePredicate,
  computeCutoffDays,
  toEpochDays,
  buildAgeGteWitness,
} from "../src/ageReference.js";

const today = new Date(Date.UTC(2026, 6, 18)); // 2026-07-18

test("exactly 18 today qualifies", () => {
  const dob = new Date(Date.UTC(2008, 6, 18));
  assert.equal(ageGtePredicate(dob, today, 18), true);
});

test("one day short of 18 does NOT qualify", () => {
  const dob = new Date(Date.UTC(2008, 6, 19));
  assert.equal(ageGtePredicate(dob, today, 18), false);
});

test("clearly older qualifies; clearly younger does not", () => {
  assert.equal(ageGtePredicate(new Date(Date.UTC(1990, 0, 1)), today, 18), true);
  assert.equal(ageGtePredicate(new Date(Date.UTC(2020, 0, 1)), today, 18), false);
});

test("witness encodes the circuit inequality: dobDays <= cutoffDays iff qualifies", () => {
  const dobQualify = new Date(Date.UTC(2000, 0, 1));
  const w = buildAgeGteWitness(dobQualify, today, 18, "12345", "67890");
  assert.ok(Number(w.dobDays) <= Number(w.cutoffDays));
  assert.equal(w.nonce, "12345");
  assert.equal(w.audienceHash, "67890");

  const dobFail = new Date(Date.UTC(2015, 0, 1));
  const w2 = buildAgeGteWitness(dobFail, today, 18, "1", "2");
  assert.ok(Number(w2.dobDays) > Number(w2.cutoffDays));
});

test("cutoff handles leap-day birthdays without throwing", () => {
  const leapToday = new Date(Date.UTC(2026, 1, 28));
  const cutoff = computeCutoffDays(leapToday, 18);
  assert.equal(typeof cutoff, "number");
  assert.ok(Number.isFinite(cutoff));
});

test("toEpochDays is monotonic", () => {
  const a = toEpochDays(new Date(Date.UTC(2020, 0, 1)));
  const b = toEpochDays(new Date(Date.UTC(2020, 0, 2)));
  assert.equal(b - a, 1);
});
