// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {console} from "forge-std-1.14.0/Script.sol";
import {DeployConstants} from "./Constants.sol";
import {DeployCreationFeeSponsorBase, SponsorParams} from "./DeployCreationFeeSponsorBase.sol";

contract DeployCreationFeeSponsor is DeployCreationFeeSponsorBase {
    function run() external {
        uint256 privateKey = vm.envUint("PRIVATE_KEY");
        address operator = vm.envAddress("DEPLOY_OPERATOR");
        SponsorParams memory params = SponsorParams({
            owner: vm.envAddress("SPONSOR_OWNER"),
            pkSeed: vm.envBytes32("SPONSOR_PK_SEED"),
            root: vm.envBytes32("SPONSOR_ROOT"),
            saltLabel: _sponsorSaltLabel()
        });

        require(operator == DeployConstants.CANONICAL_OPERATOR, "DEPLOY_OPERATOR is not the canonical operator");
        require(vm.addr(privateKey) == operator, "PRIVATE_KEY is not DEPLOY_OPERATOR's key");
        require(params.owner != address(0), "SPONSOR_OWNER must be non-zero");
        require(params.pkSeed != bytes32(0), "SPONSOR_PK_SEED must be non-zero");
        require(params.root != bytes32(0), "SPONSOR_ROOT must be non-zero");

        console.log("=== 03_DeployCreationFeeSponsor ===");
        console.log("Deploy operator:", operator);
        console.log("Sponsor owner:  ", params.owner);
        console.log("Salt label:     ", params.saltLabel);
        if (keccak256(bytes(params.saltLabel)) != keccak256(bytes(DeployConstants.CREATION_FEE_SPONSOR_SALT))) {
            console.log("!!! WARNING: SPONSOR_SALT_LABEL differs from the canonical salt !!!");
            console.log("!!! The sponsor will NOT land at the canonical address.        !!!");
            console.log("!!! Canonical salt:", DeployConstants.CREATION_FEE_SPONSOR_SALT);
        }

        address sponsor = _deploySponsorViaCreateX(operator, privateKey, params);

        console.log("CreationFeeSponsor:", sponsor);
    }
}
