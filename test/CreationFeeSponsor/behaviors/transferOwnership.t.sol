// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_transferOwnership is CreationFeeSponsorTest {
    function test_transferOwnership_handsWithdrawalToTheNewOwner() public {
        vm.prank(OWNER);
        sponsor.transferOwnership(BOB);

        vm.prank(BOB);
        sponsor.withdraw(payable(BOB), 1);
        assertEq(BOB.balance, 1);
    }

    function test_transferOwnership_revokesTheOldOwner() public {
        vm.prank(OWNER);
        sponsor.transferOwnership(BOB);

        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(OWNER);
        sponsor.withdraw(payable(OWNER), 1);
    }

    function test_transferOwnership_revertsWhen_callerIsNotTheOwner() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.transferOwnership(BOB);
    }
}
