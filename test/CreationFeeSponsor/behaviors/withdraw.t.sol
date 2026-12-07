// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_withdraw is CreationFeeSponsorTest {
    function test_withdraw_sendsTheAmountToTheRecipient() public {
        vm.prank(OWNER);
        sponsor.withdraw(payable(BOB), 0.3 ether);

        assertEq(BOB.balance, 0.3 ether);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE - 0.3 ether);
    }

    function test_withdraw_emitsWithdrawn() public {
        vm.expectEmit(address(sponsor));
        emit CreationFeeSponsor.Withdrawn(BOB, SPONSOR_BALANCE);
        vm.prank(OWNER);
        sponsor.withdraw(payable(BOB), SPONSOR_BALANCE);
    }

    function test_withdraw_revertsWhen_callerIsNotTheOwner() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.withdraw(payable(BOB), 1);
    }

    function test_withdraw_revertsWhen_amountExceedsBalance() public {
        vm.expectRevert();
        vm.prank(OWNER);
        sponsor.withdraw(payable(BOB), SPONSOR_BALANCE + 1);
    }
}
