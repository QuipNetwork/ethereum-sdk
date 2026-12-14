// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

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
            new CreationFeeSponsor.Rotation[](0)
        );
        uint64 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("deployWallet gas at the last ticket leaf", used);
        assertLt(used, 503_000);
    }
}
