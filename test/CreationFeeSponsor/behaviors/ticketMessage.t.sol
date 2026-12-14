// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_ticketMessage is CreationFeeSponsorTest {
    function test_ticketMessage_bindsTagChainSponsorKeyVersionWalletAndCommitment()
        public
        view
    {
        assertEq(
            sponsor.ticketMessage(ALICE, ALICE_IDENTITY),
            keccak256(
                abi.encode(
                    keccak256("quip.CreationFeeSponsor.ticket.v1"),
                    block.chainid,
                    address(sponsor),
                    uint256(1),
                    ALICE,
                    ALICE_IDENTITY
                )
            )
        );
    }

    function test_ticketMessage_changesWhenTheTicketKeyIsReplaced() public {
        bytes32 before = sponsor.ticketMessage(ALICE, ALICE_IDENTITY);

        _installTicketKey(_keygen("replacement-ticket-key", MAX_TICKETS));

        assertTrue(sponsor.ticketMessage(ALICE, ALICE_IDENTITY) != before);
    }

    function test_ticketMessage_matchesThePinnedVector() public {
        address pinnedSponsor = 0x5FbDB2315678afecb367f032d93F642f64180aa3;
        deployCodeTo(
            "CreationFeeSponsor.sol:CreationFeeSponsor",
            abi.encode(address(factory), OWNER),
            pinnedSponsor
        );
        vm.prank(OWNER);
        CreationFeeSponsor(payable(pinnedSponsor)).setTicketKey(
            bytes32(uint256(1)),
            bytes32(uint256(2)),
            1
        );
        vm.chainId(8453);

        assertEq(
            CreationFeeSponsor(payable(pinnedSponsor)).ticketMessage(
                0x2F6450F5E4228819e85E6395b72552372b344140,
                0xabababababababababababababababababababababababababababababababab
            ),
            0xcec7b3e8677cf349bfbc4162b757431364901ef23f974e02b3f1fbd84e1d7b8f
        );
    }
}
