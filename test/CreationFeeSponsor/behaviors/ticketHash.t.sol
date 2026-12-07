// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_ticketHash is CreationFeeSponsorTest {
    function test_ticketHash_matchesTheDigestTheBackendSigns() public view {
        assertEq(
            sponsor.ticketHash(ALICE, ALICE_IDENTITY),
            _expectedTicketDigest(address(sponsor), ALICE, ALICE_IDENTITY)
        );
    }

    function test_ticketHash_matchesThePinnedBackendVector() public {
        address pinnedSponsor = 0x5FbDB2315678afecb367f032d93F642f64180aa3;
        vm.etch(pinnedSponsor, address(sponsor).code);
        vm.chainId(8453);

        assertEq(
            CreationFeeSponsor(payable(pinnedSponsor)).ticketHash(
                0x2F6450F5E4228819e85E6395b72552372b344140,
                0xabababababababababababababababababababababababababababababababab
            ),
            0xf9f095abeebde3096107bc801dbcda2ce2d44747c73d8cfdf6f493f5317d8048
        );
    }
}
