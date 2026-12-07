// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CREATE3} from "solady-0.1.26/src/utils/CREATE3.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";
import {MockIdentityWallet} from "../../mocks/MockIdentityWallet.sol";

contract CreationFeeSponsor_deployWallet is CreationFeeSponsorTest {
    function _deployAs(
        address user,
        bytes32 commitment,
        bytes memory ticket
    ) internal returns (address) {
        vm.prank(user);
        return sponsor.deployWallet(commitment, IMPL_INDEX, PAYLOAD, ticket);
    }

    function test_deployWallet_deploysAtTheSameAddressAsADirectDeploy() public {
        bytes32 commitment = _identity(ALICE);
        address expected = CREATE3.predictDeterministicAddress(
            commitment,
            address(factory)
        );

        address wallet = _deployAs(ALICE, commitment, _ownerTicket(ALICE));

        assertEq(wallet, expected);
        assertEq(factory.wallets(commitment), wallet);
    }

    function test_deployWallet_makesTheCallerTheWalletOwner() public {
        address wallet = _deployAs(
            ALICE,
            _identity(ALICE),
            _ownerTicket(ALICE)
        );

        assertEq(MockIdentityWallet(payable(wallet)).owner(), ALICE);
        assertEq(factory.walletOwner(wallet), ALICE);
    }

    function test_deployWallet_paysTheCreationFeeFromTheSponsorBalance()
        public
    {
        uint256 aliceBefore = ALICE.balance;

        _deployAs(ALICE, _identity(ALICE), _ownerTicket(ALICE));

        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
        assertEq(address(factory).balance, CREATION_FEE);
        assertEq(ALICE.balance, aliceBefore);
    }

    function test_deployWallet_paysTheCurrentFee() public {
        vm.prank(FACTORY_ADMIN);
        factory.setCreationFee(0.001 ether);

        _deployAs(ALICE, _identity(ALICE), _ownerTicket(ALICE));

        assertEq(address(sponsor).balance, SPONSOR_BALANCE - 0.001 ether);
    }

    function test_deployWallet_emitsFeeSponsored() public {
        bytes32 commitment = _identity(ALICE);
        address expected = CREATE3.predictDeterministicAddress(
            commitment,
            address(factory)
        );

        vm.expectEmit(address(sponsor));
        emit CreationFeeSponsor.FeeSponsored(
            ALICE,
            commitment,
            expected,
            CREATION_FEE
        );
        _deployAs(ALICE, commitment, _ownerTicket(ALICE));
    }

    function test_deployWallet_revertsWhen_ticketIsNotSignedByTheOwner()
        public
    {
        (, uint256 strangerKey) = makeAddrAndKey("stranger");
        bytes32 commitment = _identity(ALICE);

        bytes memory strangerTicket = _ticket(strangerKey, ALICE, commitment);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, commitment, strangerTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedToAnotherUser()
        public
    {
        bytes32 aliceIdentity = _identity(ALICE);
        bytes memory aliceTicket = _ownerTicket(ALICE);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(BOB, aliceIdentity, aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherIdentity()
        public
    {
        bytes memory aliceTicket = _ownerTicket(ALICE);
        bytes32 otherIdentity = walletImplementation.identity(ALICE, hex"beef");

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, otherIdentity, aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedByAPreviousOwner()
        public
    {
        bytes32 aliceIdentity = _identity(ALICE);
        bytes memory staleTicket = _ownerTicket(ALICE);
        vm.prank(OWNER);
        sponsor.transferOwnership(BOB);

        vm.expectRevert(CreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, aliceIdentity, staleTicket);
    }

    function test_deployWallet_revertsWhen_ticketIsReused() public {
        bytes32 commitment = _identity(ALICE);
        bytes memory ticket = _ownerTicket(ALICE);
        _deployAs(ALICE, commitment, ticket);

        vm.expectRevert();
        _deployAs(ALICE, commitment, ticket);
        assertEq(address(sponsor).balance, SPONSOR_BALANCE - CREATION_FEE);
    }

    function test_deployWallet_revertsWhen_identityDoesNotBindTheCaller()
        public
    {
        bytes32 bobIdentity = _identity(BOB);
        bytes memory ticket = _ticket(OWNER_KEY, ALICE, bobIdentity);

        vm.expectRevert(MockIdentityWallet.IdentityMismatch.selector);
        _deployAs(ALICE, bobIdentity, ticket);
    }

    function test_deployWallet_revertsWhen_sponsorCannotCoverTheFee() public {
        vm.deal(address(sponsor), CREATION_FEE - 1);
        bytes32 aliceIdentity = _identity(ALICE);
        bytes memory ticket = _ownerTicket(ALICE);

        vm.expectRevert();
        _deployAs(ALICE, aliceIdentity, ticket);
    }
}
