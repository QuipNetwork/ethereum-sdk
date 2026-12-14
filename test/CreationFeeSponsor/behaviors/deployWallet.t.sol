// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {CREATE3} from "solady-0.1.26/src/utils/CREATE3.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_deployWallet is CreationFeeSponsorTest {
    function _deployAs(
        address user,
        bytes32 commitment,
        UXMSS.Signature memory ticket
    ) internal returns (address) {
        vm.prank(user);
        return sponsor.deployWallet(commitment, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_deploysTheUsersWalletPayingTheCurrentFee()
        public
    {
        uint256 fee = 0.001 ether;
        vm.prank(FACTORY_ADMIN);
        factory.setCreationFee(fee);
        uint256 snapshot = vm.snapshotState();
        vm.prank(ALICE);
        address direct = factory.deploySpecificWalletProxy{value: fee}(
            ALICE_IDENTITY,
            IMPL_INDEX,
            payable(ALICE),
            PAYLOAD
        );
        vm.revertToState(snapshot);
        uint256 aliceBefore = ALICE.balance;

        address sponsored = _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticket(1, ALICE, ALICE_IDENTITY)
        );

        assertEq(sponsored, direct);
        assertEq(factory.walletOwner(sponsored), ALICE);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE - fee);
        assertEq(address(factory).balance, fee);
        assertEq(ALICE.balance, aliceBefore);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedToAnotherUser()
        public
    {
        UXMSS.Signature memory aliceTicket = _ticket(1, ALICE, ALICE_IDENTITY);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(BOB, ALICE_IDENTITY, aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherIdentity()
        public
    {
        UXMSS.Signature memory aliceTicket = _ticket(1, ALICE, ALICE_IDENTITY);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, keccak256("other identity"), aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedOnAnotherChain()
        public
    {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        vm.chainId(block.chainid + 1);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherSponsor()
        public
    {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        CreationFeeSponsor otherSponsor = _deploySponsor();
        vm.deal(address(otherSponsor), SPONSOR_BALANCE);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        vm.prank(ALICE);
        otherSponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_revertsWhen_ticketUsesARotationLeaf() public {
        UXMSS.Signature memory ticket = _ticket(
            sponsor.TICKET_LEAVES() + 1,
            ALICE,
            ALICE_IDENTITY
        );

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_revertsWhen_ticketIsReused() public {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);

        vm.expectRevert(CREATE3.DeploymentFailed.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
    }
}
