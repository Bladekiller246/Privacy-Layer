/**
 * Compile the REAL PrivacyLayerAnchor.sol source with solc-js.
 *
 * packages/contracts is a Foundry project (no package.json — not an npm
 * workspace), pinned to solc 0.8.24 in foundry.toml. This package pins the
 * exact same compiler version so what gets deployed here (local devnet,
 * tests) matches what `forge build` would produce. This is a DEV/TEST
 * compile path — production deployment should still go through Foundry's own
 * pipeline (`forge build` / `forge script`) once it's available in CI; this
 * exists so the on-chain wiring is exercisable and testable without
 * requiring the Foundry toolchain to be installed.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import solc from "solc";

const here = dirname(fileURLToPath(import.meta.url));
const CONTRACT_PATH = join(here, "..", "..", "contracts", "src", "PrivacyLayerAnchor.sol");
const CONTRACT_NAME = "PrivacyLayerAnchor";

export interface CompiledContract {
  abi: unknown[];
  bytecode: string;
}

export function compilePrivacyLayerAnchor(): CompiledContract {
  const source = readFileSync(CONTRACT_PATH, "utf8");

  const input = {
    language: "Solidity",
    sources: {
      [`${CONTRACT_NAME}.sol`]: { content: source },
    },
    settings: {
      optimizer: { enabled: true, runs: 200 }, // matches foundry.toml
      outputSelection: {
        "*": { "*": ["abi", "evm.bytecode.object"] },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input))) as {
    errors?: Array<{ severity: string; formattedMessage: string }>;
    contracts?: Record<string, Record<string, { abi: unknown[]; evm: { bytecode: { object: string } } }>>;
  };

  const fatalErrors = (output.errors ?? []).filter((e) => e.severity === "error");
  if (fatalErrors.length > 0) {
    throw new Error(`Solidity compilation failed:\n${fatalErrors.map((e) => e.formattedMessage).join("\n")}`);
  }

  const compiled = output.contracts?.[`${CONTRACT_NAME}.sol`]?.[CONTRACT_NAME];
  if (!compiled) {
    throw new Error(`Compiled output did not contain contract '${CONTRACT_NAME}'`);
  }

  return { abi: compiled.abi, bytecode: `0x${compiled.evm.bytecode.object}` };
}
