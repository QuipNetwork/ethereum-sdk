// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_deployWalletGas is CreationFeeSponsorTest {
    uint32 public constant GAS_TICKETS = 64;

    function _ticketKeySeed() internal pure override returns (bytes memory) {
        return "sponsor-gas-ticket-key";
    }

    function _ticketBudget() internal pure override returns (uint32) {
        return GAS_TICKETS;
    }

    function test_simulation_deployWalletGasAtTheLastLeaf() public {
        UXMSS.Signature memory ticket = _ticket(
            GAS_TICKETS,
            ALICE,
            ALICE_IDENTITY
        );
        vm.prank(ALICE);
        sponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
        uint64 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("deployWallet gas at the last leaf", used);
        assertLt(used, 503_000);
    }
}
