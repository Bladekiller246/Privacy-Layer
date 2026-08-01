/**
 * @privacylayer/anchor-client — thin ethers.js wrapper for
 * PrivacyLayerAnchor.sol, the ONLY on-chain component of PrivacyLayer.
 *
 * The contract stores three 32-byte commitments and nothing else — no
 * credentials, no DIDs, no per-user or per-presentation data
 * (02_ARCHITECTURE §2 invariant 2):
 *   - consentRoot        Merkle root of the off-chain consent transparency log
 *   - trustRegistryHash  hash of the signed issuer/verifier registry version
 *   - circuitVkeyHash    pinned Groth16 verification-key hashes per circuit
 *
 * This client is transport-agnostic w.r.t. WHICH chain it talks to: point it
 * at a local devnet for tests, or at Polygon Amoy/mainnet in production by
 * changing only the RPC URL and key — same contract, same ABI, same calls.
 */
import { Contract, ContractFactory, JsonRpcProvider, NonceManager, Wallet, keccak256, toUtf8Bytes, type InterfaceAbi } from "ethers";
import { compilePrivacyLayerAnchor } from "./compile.js";

export { compilePrivacyLayerAnchor } from "./compile.js";
export type { CompiledContract } from "./compile.js";

const ANCHOR_ABI = [
  "function owner() view returns (address)",
  "function isAnchorer(address) view returns (bool)",
  "function consentEpoch() view returns (uint256)",
  "function consentRootOf(uint256) view returns (bytes32)",
  "function consentAnchoredAt(uint256) view returns (uint256)",
  "function trustRegistryHash() view returns (bytes32)",
  "function trustRegistryVersion() view returns (uint256)",
  "function circuitVkeyHash(bytes32) view returns (bytes32)",
  "function transferOwnership(address newOwner) external",
  "function setAnchorer(address anchorer, bool allowed) external",
  "function anchorConsentRoot(bytes32 root) external returns (uint256 epoch)",
  "function updateTrustRegistry(uint256 version, bytes32 registryHash) external",
  "function pinCircuitVkey(bytes32 circuitId, bytes32 vkeyHash) external",
  "event ConsentRootAnchored(uint256 indexed epoch, bytes32 root, uint256 timestamp)",
  "event TrustRegistryUpdated(uint256 indexed version, bytes32 registryHash)",
  "event CircuitVkeyPinned(bytes32 indexed circuitId, bytes32 vkeyHash)",
];

export interface AnchorClientOptions {
  rpcUrl: string;
  /** deployer/anchorer private key (hex, 0x-prefixed or not) — KMS-held in production, never in process env long-term */
  privateKey: string;
  contractAddress: string;
}

/**
 * Resolve AnchorClientOptions from the environment. Returns `undefined` (not
 * an error) when NONE of the three are set — the caller's on-chain anchoring
 * is simply disabled, matching this codebase's convention for optional
 * external dependencies (e.g. REGISTRY_ADMIN_TOKEN, ISSUER_SEED). Throws if
 * only SOME are set, since a half-configured anchor client would silently
 * fail in a more confusing way later.
 */
export function anchorClientOptionsFromEnv(env: NodeJS.ProcessEnv = process.env): AnchorClientOptions | undefined {
  const rpcUrl = env.ANCHOR_RPC_URL;
  const privateKey = env.ANCHOR_DEPLOYER_PRIVATE_KEY;
  const contractAddress = env.ANCHOR_CONTRACT_ADDRESS;
  if (!rpcUrl && !privateKey && !contractAddress) return undefined;
  if (!rpcUrl || !privateKey || !contractAddress) {
    throw new Error(
      "partial on-chain anchor configuration: ANCHOR_RPC_URL, ANCHOR_DEPLOYER_PRIVATE_KEY, and ANCHOR_CONTRACT_ADDRESS must all be set together (or all left unset to disable anchoring)",
    );
  }
  return { rpcUrl, privateKey, contractAddress };
}

function toBytes32(hex: string): string {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error(`expected a 32-byte hex value (64 hex chars), got '${hex}'`);
  }
  return `0x${clean}`;
}

/** Circuit identifiers are free-form strings on the wallet/SDK side; the contract keys them by keccak256, matching Solidity's own `bytes32` convention for named identifiers. */
function circuitIdToBytes32(circuitId: string): string {
  return keccak256(toUtf8Bytes(circuitId));
}

export interface TxResult {
  txHash: string;
}

export class AnchorClient {
  private readonly contract: Contract;

  constructor(options: AnchorClientOptions) {
    const provider = new JsonRpcProvider(options.rpcUrl);
    const wallet = new Wallet(options.privateKey, provider);
    // NonceManager tracks the next nonce locally (incrementing after each
    // send) instead of re-querying the provider's "pending" count before
    // every transaction — some networks (ganache's instamine included) have
    // a narrow window where that query can return a stale value right after
    // a prior transaction from the same signer mines, causing a spurious
    // "incorrect nonce" rejection on rapid sequential anchoring.
    const signer = new NonceManager(wallet);
    this.contract = new Contract(options.contractAddress, ANCHOR_ABI, signer);
  }

  /** Anchor the next consent-log Merkle root (append-only; epochs are monotonic and never overwritten). */
  async anchorConsentRoot(rootHex: string): Promise<TxResult & { epoch: bigint }> {
    const tx = await this.contract.anchorConsentRoot!(toBytes32(rootHex));
    const receipt = await tx.wait();
    const epoch: bigint = await this.contract.consentEpoch!();
    return { epoch, txHash: receipt.hash as string };
  }

  /** Publish a new trust-registry version hash. Reverts (StaleVersion) if `version` did not strictly increase — this is what makes a rolled-back registry detectable. */
  async updateTrustRegistry(version: number | bigint, registryHashHex: string): Promise<TxResult> {
    const tx = await this.contract.updateTrustRegistry!(version, toBytes32(registryHashHex));
    const receipt = await tx.wait();
    return { txHash: receipt.hash as string };
  }

  /** Pin (or rotate) a circuit's Groth16 verification-key hash — wallets/SDKs should refuse proofs whose vkey hash doesn't match this. */
  async pinCircuitVkey(circuitId: string, vkeyHashHex: string): Promise<TxResult> {
    const tx = await this.contract.pinCircuitVkey!(circuitIdToBytes32(circuitId), toBytes32(vkeyHashHex));
    const receipt = await tx.wait();
    return { txHash: receipt.hash as string };
  }

  async trustRegistryVersion(): Promise<bigint> {
    return this.contract.trustRegistryVersion!();
  }

  async trustRegistryHash(): Promise<string> {
    return this.contract.trustRegistryHash!();
  }

  async consentRootAt(epoch: bigint | number): Promise<string> {
    return this.contract.consentRootOf!(epoch);
  }

  async circuitVkeyHashFor(circuitId: string): Promise<string> {
    return this.contract.circuitVkeyHash!(circuitIdToBytes32(circuitId));
  }
}

/**
 * Deploy a fresh PrivacyLayerAnchor for local development/testing — NOT for
 * production (production deploys go through Foundry's own audited pipeline;
 * see packages/contracts). Returns the deployed address.
 */
export async function deployLocalAnchor(rpcUrl: string, deployerPrivateKey: string): Promise<string> {
  const { abi, bytecode } = compilePrivacyLayerAnchor();
  const provider = new JsonRpcProvider(rpcUrl);
  const signer = new Wallet(deployerPrivateKey, provider);
  const factory = new ContractFactory(abi as InterfaceAbi, bytecode, signer);
  const deployed = await factory.deploy();
  await deployed.waitForDeployment();
  return await deployed.getAddress();
}
