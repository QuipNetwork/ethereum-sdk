// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CREATE3} from "solady-0.1.26/src/utils/CREATE3.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";
import {IWalletFactory} from "../../../contracts/interfaces/IWalletFactory.sol";

contract CreationFeeSponsor_deployWallet is CreationFeeSponsorTest {
    function _deployAs(
        address user,
        bytes32 commitment,
        bytes memory ticket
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
            _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY)
        );

        assertEq(sponsored, direct);
        assertEq(factory.wallets(ALICE_IDENTITY), sponsored);
        assertEq(factory.walletOwner(sponsored), ALICE);
    }

    function test_deployWallet_paysTheCreationFeeFromTheSponsorBalance()
        public
    {
        uint256 aliceBefore = ALICE.balance;

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY)
        );

        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
        assertEq(address(factory).balance, CREATION_FEE);
        assertEq(ALICE.balance, aliceBefore);
    }

    function test_deployWallet_paysTheCurrentFee() public {
        vm.prank(FACTORY_ADMIN);
        factory.setCreationFee(0.001 ether);

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY)
        );

        assertEq(address(sponsor).balance, SPONSOR_BALANCE - 0.001 ether);
    }

    function test_deployWallet_revertsWhen_ticketIsNotSignedByTheOwner()
        public
    {
        (, uint256 strangerKey) = makeAddrAndKey("stranger");
        bytes memory ticket = _ticket(strangerKey, ALICE, ALICE_IDENTITY);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedToAnotherUser()
        public
    {
        bytes memory aliceTicket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(BOB, ALICE_IDENTITY, aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherIdentity()
        public
    {
        bytes memory aliceTicket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, keccak256("other identity"), aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedOnAnotherChain()
        public
    {
        bytes memory ticket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);
        vm.chainId(block.chainid + 1);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherSponsor()
        public
    {
        bytes memory ticket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);
        CreationFeeSponsor otherSponsor = new CreationFeeSponsor(
            IWalletFactory(address(factory)),
            OWNER
        );
        vm.deal(address(otherSponsor), SPONSOR_BALANCE);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        vm.prank(ALICE);
        otherSponsor.deployWallet(ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedByAPreviousOwner()
        public
    {
        bytes memory staleTicket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);
        vm.prank(OWNER);
        sponsor.transferOwnership(BOB);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, staleTicket);
    }

    function test_deployWallet_revertsWhen_ticketIsReused() public {
        bytes memory ticket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);

        vm.expectRevert(CREATE3.DeploymentFailed.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
    }

    function test_deployWallet_revertsWhen_sponsorCannotCoverTheFee() public {
        vm.deal(address(sponsor), CREATION_FEE - 1);
        bytes memory ticket = _ticket(OWNER_KEY, ALICE, ALICE_IDENTITY);

        vm.expectRevert();
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }
}
