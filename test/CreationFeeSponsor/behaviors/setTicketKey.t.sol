// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {SHRINCS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/SHRINCS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_setTicketKey is CreationFeeSponsorTest {
    function test_setTicketKey_installsTheKeyAndBumpsTheVersion() public {
        SHRINCS.SigningKey memory next = _keygen("next-ticket-key", 4);

        _installTicketKey(next);

        assertEq(sponsor.pkSeed(), next.statefulPkSeed);
        assertEq(sponsor.root(), next.statefulRoot);
        assertEq(sponsor.maxSignatures(), 4);
        assertEq(sponsor.keyVersion(), 2);
    }

    function test_setTicketKey_emitsTicketKeySet() public {
        SHRINCS.SigningKey memory next = _keygen("next-ticket-key", 4);
        bytes32 treeId = keccak256(
            abi.encodePacked(next.statefulPkSeed, next.statefulRoot)
        );

        vm.expectEmit(address(sponsor));
        emit CreationFeeSponsor.TicketKeySet(
            treeId,
            next.statefulPkSeed,
            next.statefulRoot,
            4,
            2
        );
        _installTicketKey(next);
    }

    function test_setTicketKey_recordsTheTreeAsSpent() public view {
        assertTrue(
            sponsor.spentTicketTrees(
                keccak256(
                    abi.encodePacked(
                        ticketKey.statefulPkSeed,
                        ticketKey.statefulRoot
                    )
                )
            )
        );
    }

    function test_setTicketKey_revertsWhen_callerIsNotTheOwner() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.setTicketKey(bytes32(uint256(1)), bytes32(uint256(2)), 1);
    }

    function test_setTicketKey_revertsWhen_maxSignaturesIsZero() public {
        vm.expectRevert(CreationFeeSponsor.ZeroMaxSignatures.selector);
        vm.prank(OWNER);
        sponsor.setTicketKey(bytes32(uint256(1)), bytes32(uint256(2)), 0);
    }

    function test_setTicketKey_revertsWhen_treeWasInstalledBefore() public {
        _installTicketKey(_keygen("next-ticket-key", 4));
        bytes32 treeId = keccak256(
            abi.encodePacked(ticketKey.statefulPkSeed, ticketKey.statefulRoot)
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                CreationFeeSponsor.TicketTreeSpent.selector,
                treeId
            )
        );
        vm.prank(OWNER);
        sponsor.setTicketKey(
            ticketKey.statefulPkSeed,
            ticketKey.statefulRoot,
            MAX_TICKETS + 1
        );
    }
}
