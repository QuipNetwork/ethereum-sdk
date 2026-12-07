// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {IWalletFactory} from "../../contracts/interfaces/IWalletFactory.sol";

///      unless the factory-registered commitment binds the declared owner.
contract MockIdentityWallet {
    error IdentityMismatch();

    address public immutable FACTORY;
    address public owner;

    constructor(address factory) {
        FACTORY = factory;
    }

    receive() external payable {}

    function identity(
        address owner_,
        bytes calldata payload
    ) external pure returns (bytes32) {
        return keccak256(abi.encode(owner_, payload));
    }

    function initialize(
        address payable newOwner,
        bytes calldata payload
    ) external {
        if (
            IWalletFactory(FACTORY).commitmentOf(address(this)) !=
            keccak256(abi.encode(newOwner, payload))
        ) {
            revert IdentityMismatch();
        }
        owner = newOwner;
    }
}
