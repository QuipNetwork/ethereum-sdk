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
import {IWalletFactory} from "./IWalletFactory.sol";

/// @title ICreationFeeSponsor
/// @notice Pays the WalletFactory creation fee for users holding a ticket signed by the sponsor's
///         stateful UXMSS key. The key has `MAX_SIGNATURES` leaves: the first `TICKET_LEAVES`
///         sign tickets, the rest are reserved for rotating to the next key.
/// @dev Rotation is automatic: the current key hands over to the next one with a rotation
///      leaf, permissionlessly applied on each chain. If the key's master secret is lost or
///      leaked, or the rotation leaves are spent without a rotation landing, the owner resets
///      the key with `setTicketKey`: one owner transaction per chain, including chains deployed
///      later, which start on the constructor key. Use a fresh key, never a previously used
///      root. The owner can also `withdraw` the balance at any time. As a last resort, only if
///      the owner itself is lost, deploy a new sponsor under a new CreateX salt, which gives it
///      a new address.
interface ICreationFeeSponsor {
    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                         ERRORS                         */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @notice Thrown when the ticket does not verify under the current key for the caller,
    ///         commitment, chain and sponsor, or was signed at a rotation leaf.
    error InvalidTicket();

    /// @notice Thrown when `renounceOwnership` is called (always reverts), so the owner's key
    ///         reset and withdraw recovery paths can never be destroyed.
    error RenounceDisabled();

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                         EVENTS                         */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @notice Emitted when a rotation verifies, or the owner calls `setTicketKey`, and the
    ///         sponsor key is replaced.
    /// @param previousRoot The root of the key that was in force.
    /// @param newRoot The root of the key now in force.
    event KeyRotated(bytes32 indexed previousRoot, bytes32 indexed newRoot);

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                        STRUCTS                         */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @notice A hand-over from the current key to the next one.
    /// @param pkSeed The next key's public seed.
    /// @param root The next key's Merkle root.
    /// @param signature Signature by the current key, at a leaf above `TICKET_LEAVES`, over
    ///        `rotationMessage(root(), pkSeed, root)`.
    struct Rotation {
        bytes32 pkSeed;
        bytes32 root;
        UXMSS.Signature signature;
    }

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                   EXTERNAL FUNCTIONS                   */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @notice Applies `rotations` in order, then deploys the caller's wallet through the factory,
    ///         paying the current creation fee from the sponsor's balance.
    /// @dev A rotation that does not verify under the key in force at its turn is skipped, so a
    ///      rotation already landed by another deploy never blocks this one.
    /// @param commitment The wallet identity commitment passed to the factory.
    /// @param implementationIndex The vetted implementation index passed to the factory.
    /// @param payload The initialization payload passed to the factory.
    /// @param ticket Signature by the current key, at a ticket leaf, over
    ///        `ticketMessage(msg.sender, commitment)`.
    /// @param rotations Pending rotations to apply before checking the ticket.
    /// @return The deployed wallet address.
    function deployWallet(
        bytes32 commitment,
        uint256 implementationIndex,
        bytes calldata payload,
        UXMSS.Signature calldata ticket,
        Rotation[] calldata rotations
    ) external returns (address);

    /// @notice Applies `rotations` in order without deploying a wallet, so anyone can bring a
    ///         chain that has seen no recent deploys up to the current sponsor key.
    /// @dev Permissionless: each rotation is authorized by its own signature. A rotation that does
    ///      not verify under the key in force at its turn is skipped, never reverted.
    /// @param rotations Rotations to apply, oldest first.
    function rotate(Rotation[] calldata rotations) external;

    /// @notice Replaces the key in force with (`pkSeed`, `root`). Owner only. Recovery path for
    ///         a lost or leaked master secret, or for rotation leaves spent without a rotation
    ///         landing; overrides any key rotated in, including one held by an attacker.
    /// @dev Emits `KeyRotated(previous root, root)`. Applies to this chain only. Performs no
    ///      validation: the owner must supply a key whose master secret the backend holds,
    ///      and a fresh one: restoring a previously used root re-arms every rotation already
    ///      signed from it.
    /// @param pkSeed The new key's public seed.
    /// @param root The new key's Merkle root.
    function setTicketKey(bytes32 pkSeed, bytes32 root) external;

    /// @notice Sends `amount` wei of the sponsor's balance to `to`. Owner only.
    /// @param to The recipient.
    /// @param amount The amount in wei.
    function withdraw(address payable to, uint256 amount) external;

    /*´:°•.°+.*•´.*:˚.°*.˚•´.°:°•.°•.*:˚.°*.˚•´.°:°•.°+.*•´.*:*/
    /*                    VIEW FUNCTIONS                      */
    /*.•°:°.´+˚.*°.˚:*.´•*.+°.•°:´*.•°.•°:°.´:•˚°.*°.˚:*.´+°.•*/

    /// @notice The number of leaves in every sponsor key.
    /// @return The leaf count.
    function MAX_SIGNATURES() external view returns (uint32);

    /// @notice The number of low leaves usable for tickets; leaves above it sign rotations only.
    /// @return The ticket leaf count.
    function TICKET_LEAVES() external view returns (uint32);

    /// @notice The factory whose creation fee this sponsor pays.
    /// @return The factory.
    function FACTORY() external view returns (IWalletFactory);

    /// @notice The public seed of the key in force.
    /// @return The public seed.
    function pkSeed() external view returns (bytes32);

    /// @notice The Merkle root of the key in force.
    /// @return The root.
    function root() external view returns (bytes32);

    /// @notice The message a rotation from `currentRoot` to the next key signs. Chain-agnostic, so
    ///         one rotation signature lands on every chain sharing this sponsor address.
    /// @param currentRoot The root of the key signing the rotation.
    /// @param newPkSeed The next key's public seed.
    /// @param newRoot The next key's Merkle root.
    /// @return The message hash.
    function rotationMessage(
        bytes32 currentRoot,
        bytes32 newPkSeed,
        bytes32 newRoot
    ) external view returns (bytes32);

    /// @notice The message a ticket for `wallet` and `commitment` signs, bound to this chain and
    ///         sponsor.
    /// @param wallet The address that will call `deployWallet`.
    /// @param commitment The wallet identity commitment.
    /// @return The message hash.
    function ticketMessage(
        address wallet,
        bytes32 commitment
    ) external view returns (bytes32);
}
