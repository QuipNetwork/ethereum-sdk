// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsor} from "../contracts/CreationFeeSponsor.sol";
import {IWalletFactory} from "../contracts/interfaces/IWalletFactory.sol";
import {DeployConstants} from "./Constants.sol";
import {CreateXHelpers} from "./CreateXHelpers.sol";

struct SponsorParams {
    address owner;
    bytes32 pkSeed;
    bytes32 root;
    string saltLabel;
}

abstract contract DeployCreationFeeSponsorBase is CreateXHelpers {
    function _sponsorSaltLabel() internal view returns (string memory) {
        return vm.envOr("SPONSOR_SALT_LABEL", string(DeployConstants.CREATION_FEE_SPONSOR_SALT));
    }

    function _deploySponsorViaCreateX(address operator, uint256 pk, SponsorParams memory params)
        internal
        returns (address sponsor)
    {
        address factory = _predictCreateX(operator, bytes(DeployConstants.FACTORY_PROXY_SALT));
        require(factory.code.length > 0, "CreationFeeSponsor: WalletFactory proxy not deployed on this chain");
        require(
            _predictCreateX(operator, bytes(params.saltLabel)).code.length == 0,
            "CreationFeeSponsor: code already exists at the predicted address"
        );
        bytes memory initCode = abi.encodePacked(
            type(CreationFeeSponsor).creationCode,
            abi.encode(IWalletFactory(factory), params.owner, params.pkSeed, params.root)
        );
        sponsor = _createXDeploy(operator, pk, initCode, bytes(params.saltLabel), "CreationFeeSponsor");
        CreationFeeSponsor deployed = CreationFeeSponsor(payable(sponsor));
        require(address(deployed.FACTORY()) == factory, "CreationFeeSponsor: factory mismatch");
        require(deployed.owner() == params.owner, "CreationFeeSponsor: owner mismatch");
        require(deployed.pkSeed() == params.pkSeed, "CreationFeeSponsor: pkSeed mismatch");
        require(deployed.root() == params.root, "CreationFeeSponsor: root mismatch");
    }
}
