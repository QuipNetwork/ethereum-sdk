// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";

contract CreationFeeSponsor_isTicketLeafUsed is CreationFeeSponsorTest {
    function test_isTicketLeafUsed_isFalseForAFreshKey() public view {
        assertFalse(sponsor.isTicketLeafUsed(1));
        assertFalse(sponsor.isTicketLeafUsed(MAX_TICKETS));
    }

    function test_isTicketLeafUsed_isTrueOnlyForTheConsumedLeaf() public {
        _deployForAlice(3);

        assertTrue(sponsor.isTicketLeafUsed(3));
        assertFalse(sponsor.isTicketLeafUsed(2));
        assertFalse(sponsor.isTicketLeafUsed(4));
    }

    function test_isTicketLeafUsed_resetsWhenANewKeyIsInstalled() public {
        _deployForAlice(1);

        _installTicketKey(_keygen("next-ticket-key", MAX_TICKETS));

        assertFalse(sponsor.isTicketLeafUsed(1));
    }

    function _deployForAlice(uint32 leaf) internal {
        UXMSS.Signature memory ticket = _ticket(leaf, ALICE, ALICE_IDENTITY);
        vm.prank(ALICE);
        sponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
    }
}
