// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_receive is CreationFeeSponsorTest {
    function test_receive_acceptsFunding() public {
        vm.prank(ALICE);
        (bool ok, ) = address(sponsor).call{value: 0.5 ether}("");

        assertTrue(ok);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE + 0.5 ether);
    }
}
