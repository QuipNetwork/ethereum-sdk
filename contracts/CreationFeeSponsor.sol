// Copyright (C) 2025 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {SafeTransferLib} from "solady-0.1.26/src/utils/SafeTransferLib.sol";
import {IWalletFactory} from "./interfaces/IWalletFactory.sol";

contract CreationFeeSponsor is Ownable {
    error InvalidTicket();
    error ZeroMaxSignatures();
    error TicketTreeSpent(bytes32 treeId);
    error TicketLeafUsed(uint32 leaf);

    event TicketKeySet(
        bytes32 indexed treeId,
        bytes32 pkSeed,
        bytes32 root,
        uint32 maxSignatures,
        uint256 keyVersion
    );

    bytes32 public constant TICKET_TAG =
        keccak256("quip.CreationFeeSponsor.ticket.v1");

    IWalletFactory public immutable FACTORY;

    bytes32 public pkSeed;
    bytes32 public root;
    uint32 public maxSignatures;
    uint256 public keyVersion;
    mapping(bytes32 treeId => bool) public spentTicketTrees;
    mapping(uint256 version => mapping(uint256 word => uint256 bits))
        private _usedTicketLeaves;

    constructor(IWalletFactory factory, address initialOwner) {
        FACTORY = factory;
        _initializeOwner(initialOwner);
    }

    receive() external payable {}

    function setTicketKey(
        bytes32 pkSeed_,
        bytes32 root_,
        uint32 maxSignatures_
    ) external onlyOwner {
        if (maxSignatures_ == 0) revert ZeroMaxSignatures();
        bytes32 treeId = keccak256(abi.encodePacked(pkSeed_, root_));
        if (spentTicketTrees[treeId]) revert TicketTreeSpent(treeId);
        spentTicketTrees[treeId] = true;
        pkSeed = pkSeed_;
        root = root_;
        maxSignatures = maxSignatures_;
        uint256 nextVersion = keyVersion + 1;
        keyVersion = nextVersion;
        emit TicketKeySet(treeId, pkSeed_, root_, maxSignatures_, nextVersion);
    }

    function deployWallet(
        bytes32 commitment,
        uint256 implementationIndex,
        bytes calldata payload,
        UXMSS.Signature calldata ticket
    ) external returns (address) {
        if (
            !UXMSS.verify(
                pkSeed,
                root,
                maxSignatures,
                abi.encodePacked(ticketMessage(msg.sender, commitment)),
                ticket
            )
        ) {
            revert InvalidTicket();
        }
        _markTicketLeafUsed(uint32(ticket.authPath.length));
        return
            FACTORY.deploySpecificWalletProxy{value: FACTORY.creationFee()}(
                commitment,
                implementationIndex,
                payable(msg.sender),
                payload
            );
    }

    function withdraw(address payable to, uint256 amount) external onlyOwner {
        SafeTransferLib.safeTransferETH(to, amount);
    }

    function ticketMessage(
        address wallet,
        bytes32 commitment
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    TICKET_TAG,
                    block.chainid,
                    address(this),
                    keyVersion,
                    wallet,
                    commitment
                )
            );
    }

    function isTicketLeafUsed(uint32 leaf) public view returns (bool) {
        return
            (_usedTicketLeaves[keyVersion][leaf >> 8] >> (leaf & 0xff)) & 1 ==
            1;
    }

    function _markTicketLeafUsed(uint32 leaf) internal {
        if (isTicketLeafUsed(leaf)) revert TicketLeafUsed(leaf);
        _usedTicketLeaves[keyVersion][leaf >> 8] |= uint256(1) << (leaf & 0xff);
    }
}
