// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";
import {IWalletFactory} from "../../../contracts/interfaces/IWalletFactory.sol";

contract CreationFeeSponsor_ownership is CreationFeeSponsorTest {
    function test_transferOwnership_handsControlToTheNewOwner() public {
        vm.prank(OWNER);
        sponsor.transferOwnership(BOB);

        assertEq(sponsor.owner(), BOB);
        vm.prank(BOB);
        sponsor.withdraw(payable(BOB), 1);
        assertEq(BOB.balance, 1);
    }

    function test_receive_acceptsFunding() public {
        vm.deal(BOB, 1 ether);
        vm.prank(BOB);
        (bool ok, ) = address(sponsor).call{value: 1 ether}("");

        assertTrue(ok);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE + 1 ether);
    }

    function test_transferOwnership_revertsWhen_callerIsNotTheOwner() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.transferOwnership(BOB);
    }

    function test_transferOwnership_revertsWhen_newOwnerIsZero() public {
        vm.expectRevert(Ownable.NewOwnerIsZeroAddress.selector);
        vm.prank(OWNER);
        sponsor.transferOwnership(address(0));
    }

    function test_renounceOwnership_revertsAlways() public {
        vm.expectRevert(CreationFeeSponsor.RenounceDisabled.selector);
        vm.prank(OWNER);
        sponsor.renounceOwnership();
    }

    function test_constructor_revertsWhen_ownerIsZero() public {
        IWalletFactory factoryInterface = sponsor.FACTORY();

        vm.expectRevert(CreationFeeSponsor.ZeroAddressOwner.selector);
        new CreationFeeSponsor(factoryInterface, address(0));
    }
}
