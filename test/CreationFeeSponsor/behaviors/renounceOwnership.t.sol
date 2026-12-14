// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {ICreationFeeSponsor} from "../../../contracts/interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor_renounceOwnership is CreationFeeSponsorTest {
    function test_renounceOwnership_revertsWhen_calledByTheOwner() public {
        vm.expectRevert(ICreationFeeSponsor.RenounceDisabled.selector);
        vm.prank(OWNER);
        sponsor.renounceOwnership();

        assertEq(sponsor.owner(), OWNER);
    }

    function test_renounceOwnership_revertsWhen_callerIsNotTheOwner() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.renounceOwnership();
    }
}
