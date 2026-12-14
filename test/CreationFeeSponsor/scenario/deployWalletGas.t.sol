// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {console} from "forge-std-1.14.0/console.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_deployWalletGas is CreationFeeSponsorTest {
    uint32 public constant GAS_TICKETS = 64;

    function setUp() public override {
        super.setUp();
        ticketKey = _keygen("sponsor-gas-ticket-key", GAS_TICKETS);
        _installTicketKey(ticketKey);
    }

    function test_setUp() public view override {
        assertEq(sponsor.maxSignatures(), GAS_TICKETS);
        assertEq(sponsor.pkSeed(), ticketKey.statefulPkSeed);
        assertEq(sponsor.root(), ticketKey.statefulRoot);
    }

    function test_simulation_deployWalletGasAtLeaf1() public {
        _measure(1);
    }

    function test_simulation_deployWalletGasAtLeaf32() public {
        _measure(32);
    }

    function test_simulation_deployWalletGasAtLeaf64() public {
        _measure(64);
    }

    function _measure(uint32 leaf) internal {
        UXMSS.Signature memory ticket = _ticket(leaf, ALICE, ALICE_IDENTITY);
        vm.prank(ALICE);
        vm.startSnapshotGas(
            string.concat(
                "CreationFeeSponsor.deployWallet.leaf",
                vm.toString(leaf)
            )
        );
        sponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
        uint256 used = vm.stopSnapshotGas();
        console.log("deployWallet gas at leaf", leaf, used);
        assertEq(factory.walletOwner(factory.wallets(ALICE_IDENTITY)), ALICE);
    }
}
