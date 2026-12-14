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

import {UXMSS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/UXMSS.sol";
import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {SafeTransferLib} from "solady-0.1.26/src/utils/SafeTransferLib.sol";
import {IWalletFactory} from "./interfaces/IWalletFactory.sol";
import {ICreationFeeSponsor} from "./interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor is ICreationFeeSponsor, Ownable {
    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                       CONSTANTS                        */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    bytes32 private constant TICKET_TAG =
        keccak256("quip.CreationFeeSponsor.ticket.v1");
    bytes32 private constant ROTATION_TAG =
        keccak256("quip.CreationFeeSponsor.rotation.v1");

    /// @inheritdoc ICreationFeeSponsor
    uint32 public constant MAX_SIGNATURES = 64;
    /// @inheritdoc ICreationFeeSponsor
    uint32 public constant TICKET_LEAVES = MAX_SIGNATURES - 3;

    /// @inheritdoc ICreationFeeSponsor
    IWalletFactory public immutable FACTORY;

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                        STORAGE                         */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @inheritdoc ICreationFeeSponsor
    bytes32 public pkSeed;
    /// @inheritdoc ICreationFeeSponsor
    bytes32 public root;

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                      CONSTRUCTOR                       */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    constructor(
        IWalletFactory factory,
        address initialOwner,
        bytes32 pkSeed_,
        bytes32 root_
    ) {
        FACTORY = factory;
        _initializeOwner(initialOwner);
        pkSeed = pkSeed_;
        root = root_;
    }

    receive() external payable {}

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                   EXTERNAL FUNCTIONS                   */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @inheritdoc ICreationFeeSponsor
    function deployWallet(
        bytes32 commitment,
        uint256 implementationIndex,
        bytes calldata payload,
        UXMSS.Signature calldata ticket,
        Rotation[] calldata rotations
    ) external returns (address) {
        _applyRotations(rotations);
        if (
            !UXMSS.verify(
                pkSeed,
                root,
                TICKET_LEAVES,
                abi.encodePacked(ticketMessage(msg.sender, commitment)),
                ticket
            )
        ) {
            revert InvalidTicket();
        }
        return
            FACTORY.deploySpecificWalletProxy{value: FACTORY.creationFee()}(
                commitment,
                implementationIndex,
                payable(msg.sender),
                payload
            );
    }

    /// @inheritdoc ICreationFeeSponsor
    function rotate(Rotation[] calldata rotations) external {
        _applyRotations(rotations);
    }

    /// @inheritdoc ICreationFeeSponsor
    function setTicketKey(bytes32 pkSeed_, bytes32 root_) external onlyOwner {
        emit KeyRotated(root, root_);
        pkSeed = pkSeed_;
        root = root_;
    }

    /// @notice Disabled; always reverts with `RenounceDisabled`.
    function renounceOwnership() public payable override(Ownable) onlyOwner {
        revert RenounceDisabled();
    }

    /// @inheritdoc ICreationFeeSponsor
    function withdraw(address payable to, uint256 amount) external onlyOwner {
        SafeTransferLib.safeTransferETH(to, amount);
    }

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                     VIEW FUNCTIONS                     */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @inheritdoc ICreationFeeSponsor
    function rotationMessage(
        bytes32 currentRoot,
        bytes32 newPkSeed,
        bytes32 newRoot
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    ROTATION_TAG,
                    address(this),
                    currentRoot,
                    newPkSeed,
                    newRoot
                )
            );
    }

    /// @inheritdoc ICreationFeeSponsor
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
                    wallet,
                    commitment
                )
            );
    }

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                   PRIVATE FUNCTIONS                    */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    function _applyRotations(Rotation[] calldata rotations) private {
        for (uint256 i; i < rotations.length; ++i) {
            _rotate(rotations[i]);
        }
    }

    function _rotate(Rotation calldata rotation) private {
        if (
            rotation.signature.authPath.length > TICKET_LEAVES &&
            UXMSS.verify(
                pkSeed,
                root,
                MAX_SIGNATURES,
                abi.encodePacked(
                    rotationMessage(root, rotation.pkSeed, rotation.root)
                ),
                rotation.signature
            )
        ) {
            emit KeyRotated(root, rotation.root);
            pkSeed = rotation.pkSeed;
            root = rotation.root;
        }
    }
}
