/**
 * Guards docs/STATUS.md against claim drift.
 *
 * MEMORY.md §7.20 names "claims drifting from the code" as a standing problem,
 * and it has happened twice: docs asserted properties (a fixed registry key,
 * durable storage) that the code had not yet grown, and later asserted the
 * reverse after the code caught up. A prose status section cannot catch that.
 *
 * So STATUS.md is a table, and this test is the thing that reads it: every row
 * claiming ✅ must name a test file that actually exists. It cannot prove the
 * test is *meaningful* — but it does make "claim a property, cite nothing"
 * impossible, which is the failure mode that actually occurred.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..", "..");
const statusPath = join(repoRoot, "docs", "STATUS.md");

interface Row {
  property: string;
  status: string;
  testRef: string;
}

function parseRows(markdown: string): Row[] {
  const rows: Row[] = [];
  for (const line of markdown.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("|") || !trimmed.endsWith("|")) continue;
    const cells = trimmed.slice(1, -1).split("|").map((c) => c.trim());
    if (cells.length !== 3) continue;
    const [property, status, testRef] = cells as [string, string, string];
    // Skip the header row and its separator.
    if (property === "Property" || /^-+$/.test(property.replace(/\s/g, ""))) continue;
    rows.push({ property, status, testRef });
  }
  return rows;
}

test("STATUS.md exists and is parseable", () => {
  assert.ok(existsSync(statusPath), "docs/STATUS.md is missing");
  const rows = parseRows(readFileSync(statusPath, "utf8"));
  assert.ok(rows.length >= 20, `expected a populated status table, parsed ${rows.length} rows`);
});

test("every property marked built names a test file that exists", () => {
  const rows = parseRows(readFileSync(statusPath, "utf8"));
  const built = rows.filter((r) => r.status.includes("✅"));
  assert.ok(built.length > 0, "no rows marked as built — did the table format change?");

  const missing: string[] = [];
  for (const row of built) {
    // Strip markdown backticks/links to get a bare path.
    const path = row.testRef.replace(/[`\[\]]/g, "").replace(/\(.*\)$/, "").trim();
    assert.notEqual(path, "—", `"${row.property}" is marked built but cites no test`);
    if (!existsSync(join(repoRoot, path))) {
      missing.push(`"${row.property}" -> ${path}`);
    }
  }
  assert.deepEqual(
    missing,
    [],
    `STATUS.md claims these are built, but their test files do not exist:\n  ${missing.join("\n  ")}`,
  );
});

test("every property marked not-built cites no test", () => {
  // The inverse guard: prevents quietly parking a real test under a ❌ row to
  // dodge the check above, and keeps "not built" rows honest about being empty.
  const rows = parseRows(readFileSync(statusPath, "utf8"));
  const notBuilt = rows.filter((r) => r.status.includes("❌"));
  assert.ok(notBuilt.length > 0, "expected at least one not-built row — is the project done?");

  for (const row of notBuilt) {
    const ref = row.testRef.replace(/[`\[\]]/g, "").trim();
    assert.equal(
      ref,
      "—",
      `"${row.property}" is marked NOT built but cites a test (${ref}) — pick one`,
    );
  }
});

test("BBS+ unlinkability is still marked not-built", () => {
  // The specific claim that has been wrong in public-facing docs. When BBS+
  // actually lands, this test is what tells you to update README.md, STATUS.md
  // and MEMORY.md together rather than one of the three.
  const rows = parseRows(readFileSync(statusPath, "utf8"));
  const bbs = rows.find((r) => /BBS\+/.test(r.property));
  assert.ok(bbs, "the BBS+ row disappeared from STATUS.md");
  assert.ok(
    bbs.status.includes("❌"),
    "BBS+ is marked built — if that is now true, update README.md §Status and " +
      "MEMORY.md §7.3 in the same commit, then change this test",
  );
});
