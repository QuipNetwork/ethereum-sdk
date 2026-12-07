// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_ticketHash is CreationFeeSponsorTest {
    function test_ticketHash_matchesTheDigestTheBackendSigns() public view {
        assertEq(
            sponsor.ticketHash(ALICE, ALICE_IDENTITY),
            _expectedTicketDigest(address(sponsor), ALICE, ALICE_IDENTITY)
        );
    }
}
