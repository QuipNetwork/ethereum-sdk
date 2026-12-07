// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

contract MockOwnerRecordingWallet {
    address public owner;

    receive() external payable {}

    function initialize(address payable newOwner, bytes calldata) external {
        owner = newOwner;
    }
}
