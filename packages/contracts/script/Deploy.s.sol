// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {PrivacyLayerAnchor} from "../src/PrivacyLayerAnchor.sol";

/**
 * Deploy the anchor contract.
 *   forge script script/Deploy.s.sol --rpc-url amoy --broadcast
 * Networks: `amoy` (Polygon Amoy testnet) or `polygon` (Polygon PoS mainnet).
 */
contract Deploy is Script {
    function run() external returns (PrivacyLayerAnchor anchor) {
        uint256 pk = vm.envUint("DEPLOYER_PRIVATE_KEY");
        vm.startBroadcast(pk);
        anchor = new PrivacyLayerAnchor();
        vm.stopBroadcast();
    }
}
