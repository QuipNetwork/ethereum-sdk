// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

contract MockWallet {
    receive() external payable {}

    function initialize(address payable, bytes calldata) external {}
}
