#!/usr/bin/env node
/**
 * Lockfile sanity check — catches the EBADPLATFORM class of breakage BEFORE it
 * reaches CI.
 *
 * This has now broken the build twice, the same way both times: a package-lock
 * generated from a polluted `node_modules` picks up entries that npm marks
 * `extraneous`, and among them a platform-specific package (`fsevents`, macOS
 * only) recorded WITHOUT `"optional": true`. `npm ci` on Linux then treats a
 * darwin-only binary as mandatory and dies:
 *
 *   npm error code EBADPLATFORM
 *   npm error notsup Unsupported platform for fsevents@2.3.2: wanted {"os":"darwin"}
 *
 * It is invisible locally for two reasons — npm 11 tolerates the entries that
 * npm 10 (shipped with Node 22, which CI uses) refuses, and a developer on
 * macOS never notices a darwin-only dependency at all.
 *
 * Fix when this fires: `npm install --package-lock-only` regenerates the tree
 * from the manifests alone, ignoring whatever is currently in node_modules.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
const problems = [];

for (const [path, entry] of Object.entries(lock.packages ?? {})) {
  // `extraneous` means "present in node_modules but not required by the tree".
  // A lockfile is a description of the ideal tree, so nothing in it should be
  // extraneous; when entries are, the lock was generated from a dirty install.
  if (entry.extraneous) {
    problems.push({ path, why: "extraneous (lock generated from a polluted node_modules)" });
    continue;
  }
  // A platform-restricted package that is not optional is mandatory everywhere
  // — including on the platforms it refuses to install on.
  const restricted = entry.os ?? entry.cpu;
  if (restricted && !entry.optional) {
    problems.push({
      path,
      why: `restricted to ${JSON.stringify(entry.os ?? entry.cpu)} but not marked optional — npm ci will fail on every other platform`,
    });
  }
}

if (problems.length) {
  console.error(`package-lock.json has ${problems.length} problem(s):\n`);
  for (const p of problems.slice(0, 20)) console.error(`  ${p.path}\n    ${p.why}`);
  if (problems.length > 20) console.error(`  ... and ${problems.length - 20} more`);
  console.error("\nRegenerate it with:  npm install --package-lock-only");
  process.exit(1);
}

console.log(`package-lock.json OK — ${Object.keys(lock.packages ?? {}).length} entries, none extraneous or wrongly-mandatory`);
