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

    function test_setUp() public view override {
        assertEq(sponsor.MAX_SIGNATURES(), GAS_TICKETS);
        assertEq(sponsor.PK_SEED(), ticketKey.statefulPkSeed);
        assertEq(sponsor.ROOT(), ticketKey.statefulRoot);
    }

    function test_simulation_deployWalletGasAtLeaf1() public {
        _measure(1, 450_000);
    }

    function test_simulation_deployWalletGasAtLeaf32() public {
        _measure(32, 480_000);
    }

    function test_simulation_deployWalletGasAtLeaf64() public {
        _measure(64, 510_000);
    }

    function _measure(uint32 leaf, uint64 maxGas) internal {
        UXMSS.Signature memory ticket = _ticket(leaf, ALICE, ALICE_IDENTITY);
        vm.prank(ALICE);
        sponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
        uint64 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint(
            string.concat("deployWallet gas at leaf ", vm.toString(leaf)),
            used
        );
        emit log_named_uint(
            "deployWallet calldata bytes",
            abi
                .encodeCall(
                    sponsor.deployWallet,
                    (ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket)
                )
                .length
        );
        assertLt(used, maxGas);
    }
}
