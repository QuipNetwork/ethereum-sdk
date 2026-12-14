// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {SHRINCS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/SHRINCS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_setTicketKey is CreationFeeSponsorTest {
    function test_setTicketKey_installsTheKeyAndReplacesThePreviousKey()
        public
    {
        SHRINCS.SigningKey memory next = _keygen("next-ticket-key", 4);

        _installTicketKey(next);

        assertEq(sponsor.pkSeed(), next.statefulPkSeed);
        assertEq(sponsor.root(), next.statefulRoot);
        assertEq(sponsor.maxSignatures(), 4);
    }

    function test_setTicketKey_revertsWhen_callerIsNotTheOwner() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.setTicketKey(bytes32(uint256(1)), bytes32(uint256(2)), 1);
    }
}
