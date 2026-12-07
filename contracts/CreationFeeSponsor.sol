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

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {SafeTransferLib} from "solady-0.1.26/src/utils/SafeTransferLib.sol";
import {SignatureCheckerLib} from "solady-0.1.26/src/utils/SignatureCheckerLib.sol";
import {IWalletFactory} from "./interfaces/IWalletFactory.sol";

contract CreationFeeSponsor is Ownable {
    error InvalidTicket();

    IWalletFactory public immutable FACTORY;

    constructor(IWalletFactory factory, address initialOwner) {
        FACTORY = factory;
        _initializeOwner(initialOwner);
    }

    receive() external payable {}

    function deployWallet(
        bytes32 commitment,
        uint256 implementationIndex,
        bytes calldata payload,
        bytes calldata ticket
    ) external returns (address) {
        if (
            !SignatureCheckerLib.isValidSignatureNowCalldata(
                owner(),
                ticketHash(msg.sender, commitment),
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

    function withdraw(address payable to, uint256 amount) external onlyOwner {
        SafeTransferLib.safeTransferETH(to, amount);
    }

    function ticketHash(
        address walletOwner,
        bytes32 commitment
    ) public view returns (bytes32) {
        return
            SignatureCheckerLib.toEthSignedMessageHash(
                keccak256(
                    abi.encode(
                        block.chainid,
                        address(this),
                        walletOwner,
                        commitment
                    )
                )
            );
    }
}
