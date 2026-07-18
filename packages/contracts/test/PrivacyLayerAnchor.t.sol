// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PrivacyLayerAnchor} from "../src/PrivacyLayerAnchor.sol";

contract PrivacyLayerAnchorTest is Test {
    PrivacyLayerAnchor internal anchor;
    address internal owner = address(this);
    address internal anchorer = address(0xA11CE);
    address internal outsider = address(0xB0B);

    function setUp() public {
        anchor = new PrivacyLayerAnchor();
    }

    function testOwnerIsDeployerAndAnchorer() public view {
        assertEq(anchor.owner(), owner);
        assertTrue(anchor.isAnchorer(owner));
    }

    function testAnchorConsentRootIncrementsEpoch() public {
        uint256 e1 = anchor.anchorConsentRoot(keccak256("root-1"));
        uint256 e2 = anchor.anchorConsentRoot(keccak256("root-2"));
        assertEq(e1, 1);
        assertEq(e2, 2);
        assertEq(anchor.consentRootOf(1), keccak256("root-1"));
        assertEq(anchor.consentRootOf(2), keccak256("root-2"));
        assertGt(anchor.consentAnchoredAt(1), 0);
    }

    function testNonAnchorerCannotAnchor() public {
        vm.prank(outsider);
        vm.expectRevert(PrivacyLayerAnchor.NotAnchorer.selector);
        anchor.anchorConsentRoot(keccak256("x"));
    }

    function testGrantAndRevokeAnchorer() public {
        anchor.setAnchorer(anchorer, true);
        vm.prank(anchorer);
        uint256 e = anchor.anchorConsentRoot(keccak256("r"));
        assertEq(e, 1);

        anchor.setAnchorer(anchorer, false);
        vm.prank(anchorer);
        vm.expectRevert(PrivacyLayerAnchor.NotAnchorer.selector);
        anchor.anchorConsentRoot(keccak256("r2"));
    }

    function testZeroRootRejected() public {
        vm.expectRevert(PrivacyLayerAnchor.ZeroValue.selector);
        anchor.anchorConsentRoot(bytes32(0));
    }

    function testTrustRegistryMustIncreaseVersion() public {
        anchor.updateTrustRegistry(1, keccak256("v1"));
        assertEq(anchor.trustRegistryVersion(), 1);
        assertEq(anchor.trustRegistryHash(), keccak256("v1"));

        vm.expectRevert(PrivacyLayerAnchor.StaleVersion.selector);
        anchor.updateTrustRegistry(1, keccak256("v1-again"));

        anchor.updateTrustRegistry(2, keccak256("v2"));
        assertEq(anchor.trustRegistryVersion(), 2);
    }

    function testOnlyOwnerUpdatesRegistry() public {
        vm.prank(outsider);
        vm.expectRevert(PrivacyLayerAnchor.NotOwner.selector);
        anchor.updateTrustRegistry(1, keccak256("v1"));
    }

    function testPinCircuitVkey() public {
        bytes32 id = keccak256("age_gte");
        anchor.pinCircuitVkey(id, keccak256("vkey-1"));
        assertEq(anchor.circuitVkeyHash(id), keccak256("vkey-1"));
        // rotation allowed by owner
        anchor.pinCircuitVkey(id, keccak256("vkey-2"));
        assertEq(anchor.circuitVkeyHash(id), keccak256("vkey-2"));
    }

    function testTransferOwnership() public {
        anchor.transferOwnership(anchorer);
        assertEq(anchor.owner(), anchorer);
        vm.expectRevert(PrivacyLayerAnchor.NotOwner.selector);
        anchor.updateTrustRegistry(1, keccak256("v1"));
    }
}
