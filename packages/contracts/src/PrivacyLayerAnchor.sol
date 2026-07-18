// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title PrivacyLayerAnchor
 * @notice The ONLY on-chain component of PrivacyLayer. It stores 32-byte
 *         commitments — nothing per-user, per-credential, or per-presentation.
 *         (02_ARCHITECTURE §2 invariant 2; fixes the deck's on-chain consent
 *         log, 04_SECURITY_HARDENING V1 / gap G5.)
 *
 *         Three commitment kinds:
 *           1. consentRoot        — Merkle root of the off-chain consent
 *                                   transparency log (batched hourly).
 *           2. trustRegistryHash  — hash of the signed issuer/verifier registry
 *                                   version (tamper-evidence, gap G11/V18).
 *           3. circuitVkeyHash    — pinned Groth16 verification-key hashes so a
 *                                   swapped key fails closed (gap G2/V2).
 *
 *         Deliberately tiny and dependency-free so it can be fully audited
 *         (Slither + manual review, 04_SECURITY_HARDENING §7).
 */
contract PrivacyLayerAnchor {
    address public owner;

    // address => can submit consent roots
    mapping(address => bool) public isAnchorer;

    uint256 public consentEpoch;
    // epoch => consent Merkle root
    mapping(uint256 => bytes32) public consentRootOf;
    // epoch => block timestamp it was anchored
    mapping(uint256 => uint256) public consentAnchoredAt;

    bytes32 public trustRegistryHash;
    uint256 public trustRegistryVersion;

    // keccak256(circuitId) => pinned verification-key hash
    mapping(bytes32 => bytes32) public circuitVkeyHash;

    event OwnerChanged(address indexed previousOwner, address indexed newOwner);
    event AnchorerSet(address indexed anchorer, bool allowed);
    event ConsentRootAnchored(uint256 indexed epoch, bytes32 root, uint256 timestamp);
    event TrustRegistryUpdated(uint256 indexed version, bytes32 registryHash);
    event CircuitVkeyPinned(bytes32 indexed circuitId, bytes32 vkeyHash);

    error NotOwner();
    error NotAnchorer();
    error ZeroAddress();
    error ZeroValue();
    error StaleVersion();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyAnchorer() {
        if (!isAnchorer[msg.sender]) revert NotAnchorer();
        _;
    }

    constructor() {
        owner = msg.sender;
        isAnchorer[msg.sender] = true;
        emit OwnerChanged(address(0), msg.sender);
        emit AnchorerSet(msg.sender, true);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }

    function setAnchorer(address anchorer, bool allowed) external onlyOwner {
        if (anchorer == address(0)) revert ZeroAddress();
        isAnchorer[anchorer] = allowed;
        emit AnchorerSet(anchorer, allowed);
    }

    /**
     * @notice Anchor the next consent-log Merkle root. Monotonic epochs; a root
     *         is never overwritten (append-only history).
     */
    function anchorConsentRoot(bytes32 root) external onlyAnchorer returns (uint256 epoch) {
        if (root == bytes32(0)) revert ZeroValue();
        epoch = ++consentEpoch;
        consentRootOf[epoch] = root;
        consentAnchoredAt[epoch] = block.timestamp;
        emit ConsentRootAnchored(epoch, root, block.timestamp);
    }

    /**
     * @notice Publish a new trust-registry version hash. Version must strictly
     *         increase to prevent rollback to a compromised registry.
     */
    function updateTrustRegistry(uint256 version, bytes32 registryHash) external onlyOwner {
        if (registryHash == bytes32(0)) revert ZeroValue();
        if (version <= trustRegistryVersion) revert StaleVersion();
        trustRegistryVersion = version;
        trustRegistryHash = registryHash;
        emit TrustRegistryUpdated(version, registryHash);
    }

    /**
     * @notice Pin (or rotate) the verification-key hash for a named circuit.
     *         Wallets/SDKs refuse proofs whose vkey hash does not match.
     */
    function pinCircuitVkey(bytes32 circuitId, bytes32 vkeyHash) external onlyOwner {
        if (vkeyHash == bytes32(0)) revert ZeroValue();
        circuitVkeyHash[circuitId] = vkeyHash;
        emit CircuitVkeyPinned(circuitId, vkeyHash);
    }
}
