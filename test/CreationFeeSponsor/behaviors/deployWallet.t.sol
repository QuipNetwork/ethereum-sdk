// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/SHRINCS.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.3.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";
import {IWalletFactory} from "../../../contracts/interfaces/IWalletFactory.sol";

contract CreationFeeSponsor_deployWallet is CreationFeeSponsorTest {
    function _deployAs(
        address user,
        bytes32 commitment,
        UXMSS.Signature memory ticket
    ) internal returns (address) {
        vm.prank(user);
        return sponsor.deployWallet(commitment, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_matchesADirectDeployByTheUser() public {
        uint256 snapshot = vm.snapshotState();
        vm.prank(ALICE);
        address direct = factory.deploySpecificWalletProxy{value: CREATION_FEE}(
            ALICE_IDENTITY,
            IMPL_INDEX,
            payable(ALICE),
            PAYLOAD
        );
        vm.revertToState(snapshot);

        address sponsored = _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticket(1, ALICE, ALICE_IDENTITY)
        );

        assertEq(sponsored, direct);
        assertEq(factory.wallets(ALICE_IDENTITY), sponsored);
        assertEq(factory.walletOwner(sponsored), ALICE);
    }

    function test_deployWallet_paysTheCreationFeeFromTheSponsorBalance()
        public
    {
        uint256 aliceBefore = ALICE.balance;

        _deployAs(ALICE, ALICE_IDENTITY, _ticket(1, ALICE, ALICE_IDENTITY));

        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
        assertEq(address(factory).balance, CREATION_FEE);
        assertEq(ALICE.balance, aliceBefore);
    }

    function test_deployWallet_paysTheCurrentFee() public {
        vm.prank(FACTORY_ADMIN);
        factory.setCreationFee(0.001 ether);

        _deployAs(ALICE, ALICE_IDENTITY, _ticket(1, ALICE, ALICE_IDENTITY));

        assertEq(address(sponsor).balance, SPONSOR_BALANCE - 0.001 ether);
    }

    function test_deployWallet_acceptsAnyUnusedLeafOutOfOrder() public {
        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticket(MAX_TICKETS, ALICE, ALICE_IDENTITY)
        );

        assertEq(factory.walletOwner(factory.wallets(ALICE_IDENTITY)), ALICE);
    }

    function test_deployWallet_acceptsTheLastLeafOfTheInstalledBudget() public {
        SHRINCS.SigningKey memory wide = _keygen(
            "wide-ticket-key",
            MAX_TICKETS
        );
        vm.prank(OWNER);
        sponsor.setTicketKey(wide.statefulPkSeed, wide.statefulRoot, 4);

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _signTicket(wide, 4, sponsor.ticketMessage(ALICE, ALICE_IDENTITY))
        );

        assertEq(factory.walletOwner(factory.wallets(ALICE_IDENTITY)), ALICE);
    }

    function test_deployWallet_revertsWhen_noTicketKeyIsInstalled() public {
        CreationFeeSponsor fresh = new CreationFeeSponsor(
            IWalletFactory(address(factory)),
            OWNER
        );
        vm.deal(address(fresh), SPONSOR_BALANCE);
        assertEq(fresh.keyVersion(), 0);
        assertEq(fresh.maxSignatures(), 0);
        assertEq(fresh.root(), bytes32(0));
        UXMSS.Signature memory ticket = _signTicket(
            ticketKey,
            1,
            fresh.ticketMessage(ALICE, ALICE_IDENTITY)
        );

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        vm.prank(ALICE);
        fresh.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_revertsWhen_ticketIsSignedByAnotherKey() public {
        UXMSS.Signature memory ticket = _signTicket(
            _keygen("stranger-ticket-key", MAX_TICKETS),
            1,
            sponsor.ticketMessage(ALICE, ALICE_IDENTITY)
        );

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_revertsWhen_ticketWasSignedUnderAReplacedKey()
        public
    {
        UXMSS.Signature memory staleTicket = _ticket(1, ALICE, ALICE_IDENTITY);
        _installTicketKey(_keygen("replacement-ticket-key", MAX_TICKETS));

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, staleTicket);
    }

    function test_deployWallet_revertsWhen_leafExceedsTheInstalledBudget()
        public
    {
        SHRINCS.SigningKey memory wide = _keygen(
            "wide-ticket-key",
            MAX_TICKETS
        );
        vm.prank(OWNER);
        sponsor.setTicketKey(wide.statefulPkSeed, wide.statefulRoot, 4);
        UXMSS.Signature memory ticket = _signTicket(
            wide,
            5,
            sponsor.ticketMessage(ALICE, ALICE_IDENTITY)
        );

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_keepsTicketsValidAcrossOwnershipTransfer()
        public
    {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        vm.prank(OWNER);
        sponsor.transferOwnership(BOB);

        _deployAs(ALICE, ALICE_IDENTITY, ticket);

        assertEq(factory.walletOwner(factory.wallets(ALICE_IDENTITY)), ALICE);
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
        CreationFeeSponsor otherSponsor = new CreationFeeSponsor(
            IWalletFactory(address(factory)),
            OWNER
        );
        vm.deal(address(otherSponsor), SPONSOR_BALANCE);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        vm.prank(ALICE);
        otherSponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_reopensLeavesUnderANewKey() public {
        _deployAs(ALICE, ALICE_IDENTITY, _ticket(1, ALICE, ALICE_IDENTITY));
        SHRINCS.SigningKey memory next = _keygen(
            "next-ticket-key",
            MAX_TICKETS
        );
        _installTicketKey(next);

        _deployAs(
            BOB,
            keccak256("bob identity"),
            _signTicket(
                next,
                1,
                sponsor.ticketMessage(BOB, keccak256("bob identity"))
            )
        );

        assertTrue(sponsor.isTicketLeafUsed(1));
    }

    function test_deployWallet_revertsWhen_leafWasAlreadyUsed() public {
        _deployAs(ALICE, ALICE_IDENTITY, _ticket(1, ALICE, ALICE_IDENTITY));
        bytes32 bobIdentity = keccak256("bob identity");
        UXMSS.Signature memory reusedLeaf = _ticket(1, BOB, bobIdentity);

        vm.expectRevert(
            abi.encodeWithSelector(
                CreationFeeSponsor.TicketLeafUsed.selector,
                uint32(1)
            )
        );
        _deployAs(BOB, bobIdentity, reusedLeaf);
    }

    function test_deployWallet_revertsWhen_ticketIsReused() public {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);

        vm.expectRevert(
            abi.encodeWithSelector(
                CreationFeeSponsor.TicketLeafUsed.selector,
                uint32(1)
            )
        );
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
    }

    function test_deployWallet_revertsWhen_sponsorCannotCoverTheFee() public {
        vm.deal(address(sponsor), CREATION_FEE - 1);
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);

        vm.expectRevert();
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }
}
