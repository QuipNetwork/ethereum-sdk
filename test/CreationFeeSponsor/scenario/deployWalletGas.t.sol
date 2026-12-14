// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/SHRINCS.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {ICreationFeeSponsor} from "../../../contracts/interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor_deployWalletGas is CreationFeeSponsorTest {
    function _ticketKeySeed() internal pure override returns (bytes memory) {
        return "sponsor-gas-ticket-key";
    }

    function test_simulation_deployWalletGasAtTheLastTicketLeaf() public {
        UXMSS.Signature memory ticket = _ticket(
            sponsor.TICKET_LEAVES(),
            ALICE,
            ALICE_IDENTITY
        );
        vm.prank(ALICE);
        sponsor.deployWallet(
            ALICE_IDENTITY,
            IMPL_INDEX,
            PAYLOAD,
            ticket,
            new ICreationFeeSponsor.Rotation[](0)
        );
        uint64 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("deployWallet gas at the last ticket leaf", used);
        assertLt(used, 503_000);
    }

    function test_simulation_deployWalletGasWithOneRotation() public {
        SHRINCS.SigningKey memory next = _keygen("sponsor-gas-next-key");
        ICreationFeeSponsor.Rotation[]
            memory rotations = new ICreationFeeSponsor.Rotation[](1);
        rotations[0] = _rotation(ticketKey, 62, next, sponsor);
        UXMSS.Signature memory ticket = _signTicket(
            next,
            sponsor.TICKET_LEAVES(),
            sponsor.ticketMessage(ALICE, ALICE_IDENTITY)
        );
        vm.prank(ALICE);
        sponsor.deployWallet(
            ALICE_IDENTITY,
            IMPL_INDEX,
            PAYLOAD,
            ticket,
            rotations
        );
        uint64 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("deployWallet gas with one rotation", used);
        assertLt(used, 743_000);
    }
}
