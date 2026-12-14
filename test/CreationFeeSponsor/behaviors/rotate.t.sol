// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/SHRINCS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {ICreationFeeSponsor} from "../../../contracts/interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor_rotate is CreationFeeSponsorTest {
    function test_rotate_catchesUpTwoRotationsWithoutADeploy() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        SHRINCS.SigningKey memory last = _keygen("last-key");
        ICreationFeeSponsor.Rotation[]
            memory rotations = new ICreationFeeSponsor.Rotation[](2);
        rotations[0] = _rotation(ticketKey, 64, next, sponsor);
        rotations[1] = _rotation(next, 63, last, sponsor);

        vm.prank(BOB);
        sponsor.rotate(rotations);

        assertEq(sponsor.pkSeed(), last.statefulPkSeed);
        assertEq(sponsor.root(), last.statefulRoot);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE);
    }

    function test_rotate_leavesTheKeyWhenTheRotationDoesNotVerify() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        ICreationFeeSponsor.Rotation[]
            memory rotations = new ICreationFeeSponsor.Rotation[](1);
        rotations[0] = _rotation(ticketKey, 62, next, sponsor);
        rotations[0].signature.randomizer = keccak256("garbage");

        vm.recordLogs();
        vm.prank(BOB);
        sponsor.rotate(rotations);

        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(sponsor.pkSeed(), ticketKey.statefulPkSeed);
        assertEq(sponsor.root(), ticketKey.statefulRoot);
    }
}
