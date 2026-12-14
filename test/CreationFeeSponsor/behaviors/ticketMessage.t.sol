// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_ticketMessage is CreationFeeSponsorTest {
    function test_ticketMessage_bindsTagChainSponsorWalletAndCommitment()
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
                    ALICE,
                    ALICE_IDENTITY
                )
            )
        );
    }

    function test_ticketMessage_matchesThePinnedVector() public {
        address pinnedSponsor = 0x5FbDB2315678afecb367f032d93F642f64180aa3;
        deployCodeTo(
            "CreationFeeSponsor.sol:CreationFeeSponsor",
            abi.encode(
                address(factory),
                OWNER,
                bytes32(0),
                bytes32(0),
                uint32(0)
            ),
            pinnedSponsor
        );
        vm.chainId(8453);

        assertEq(
            CreationFeeSponsor(payable(pinnedSponsor)).ticketMessage(
                0x2F6450F5E4228819e85E6395b72552372b344140,
                0xabababababababababababababababababababababababababababababababab
            ),
            0x5755fef94e7956b75d7da4cead05e1f981c0a1612629601083318c3970a39d3a
        );
    }
}
