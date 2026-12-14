// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/SHRINCS.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/UXMSS.sol";
import {CREATE3} from "solady-0.1.26/src/utils/CREATE3.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";
import {ICreationFeeSponsor} from "../../../contracts/interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor_deployWallet is CreationFeeSponsorTest {
    function _deployAs(
        address user,
        bytes32 commitment,
        UXMSS.Signature memory ticket
    ) internal returns (address) {
        return _deployAs(user, commitment, ticket, _noRotations());
    }

    function _deployAs(
        address user,
        bytes32 commitment,
        UXMSS.Signature memory ticket,
        ICreationFeeSponsor.Rotation[] memory rotations
    ) internal returns (address) {
        vm.prank(user);
        return
            sponsor.deployWallet(
                commitment,
                IMPL_INDEX,
                PAYLOAD,
                ticket,
                rotations
            );
    }

    function _noRotations()
        internal
        pure
        returns (ICreationFeeSponsor.Rotation[] memory)
    {
        return new ICreationFeeSponsor.Rotation[](0);
    }

    function _oneRotation(
        ICreationFeeSponsor.Rotation memory rotation
    ) internal pure returns (ICreationFeeSponsor.Rotation[] memory rotations) {
        rotations = new ICreationFeeSponsor.Rotation[](1);
        rotations[0] = rotation;
    }

    function _ticketFrom(
        SHRINCS.SigningKey memory key,
        address user,
        bytes32 commitment
    ) internal view returns (UXMSS.Signature memory) {
        return _signTicket(key, 1, sponsor.ticketMessage(user, commitment));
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

    function test_deployWallet_appliesARotationBeforeCheckingTheTicket()
        public
    {
        SHRINCS.SigningKey memory next = _keygen("next-key");

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticketFrom(next, ALICE, ALICE_IDENTITY),
            _oneRotation(_rotation(ticketKey, 62, next, sponsor))
        );

        assertEq(sponsor.pkSeed(), next.statefulPkSeed);
        assertEq(sponsor.root(), next.statefulRoot);
    }

    function test_deployWallet_emitsKeyRotatedForAnAppliedRotation() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        ICreationFeeSponsor.Rotation[] memory rotations = _oneRotation(
            _rotation(ticketKey, 62, next, sponsor)
        );
        UXMSS.Signature memory ticket = _ticketFrom(
            next,
            ALICE,
            ALICE_IDENTITY
        );

        vm.expectEmit(address(sponsor));
        emit ICreationFeeSponsor.KeyRotated(
            ticketKey.statefulRoot,
            next.statefulRoot
        );
        _deployAs(ALICE, ALICE_IDENTITY, ticket, rotations);
    }

    function test_deployWallet_appliesPendingRotationsInOrder() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        SHRINCS.SigningKey memory last = _keygen("last-key");
        ICreationFeeSponsor.Rotation[]
            memory rotations = new ICreationFeeSponsor.Rotation[](2);
        rotations[0] = _rotation(ticketKey, 64, next, sponsor);
        rotations[1] = _rotation(next, 63, last, sponsor);

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticketFrom(last, ALICE, ALICE_IDENTITY),
            rotations
        );

        assertEq(sponsor.root(), last.statefulRoot);
    }

    function test_deployWallet_acceptsARotationSignedWithoutAChainId() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        ICreationFeeSponsor.Rotation memory rotation = _rotation(
            ticketKey,
            62,
            next,
            sponsor
        );
        vm.chainId(block.chainid + 1);

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticketFrom(next, ALICE, ALICE_IDENTITY),
            _oneRotation(rotation)
        );

        assertEq(sponsor.root(), next.statefulRoot);
    }

    function test_deployWallet_skipsARotationAlreadyAppliedByAnotherDeploy()
        public
    {
        bytes32 bobIdentity = keccak256("bob identity");
        SHRINCS.SigningKey memory next = _keygen("next-key");
        ICreationFeeSponsor.Rotation[] memory rotations = _oneRotation(
            _rotation(ticketKey, 62, next, sponsor)
        );
        UXMSS.Signature memory aliceTicket = _ticketFrom(
            next,
            ALICE,
            ALICE_IDENTITY
        );
        UXMSS.Signature memory bobTicket = _signTicket(
            next,
            2,
            sponsor.ticketMessage(BOB, bobIdentity)
        );
        _deployAs(ALICE, ALICE_IDENTITY, aliceTicket, rotations);

        _deployAs(BOB, bobIdentity, bobTicket, rotations);

        assertEq(sponsor.root(), next.statefulRoot);
    }

    function test_deployWallet_skipsAnUnverifiableRotation() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        ICreationFeeSponsor.Rotation[] memory rotations = _oneRotation(
            _rotation(ticketKey, 62, next, sponsor)
        );
        rotations[0].signature.randomizer = keccak256("garbage");

        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticket(1, ALICE, ALICE_IDENTITY),
            rotations
        );

        assertEq(sponsor.root(), ticketKey.statefulRoot);
    }

    function test_deployWallet_revertsWhen_ticketIsSignedByARotatedOutKey()
        public
    {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        _deployAs(
            ALICE,
            ALICE_IDENTITY,
            _ticketFrom(next, ALICE, ALICE_IDENTITY),
            _oneRotation(_rotation(ticketKey, 62, next, sponsor))
        );
        UXMSS.Signature memory oldKeyTicket = _ticket(2, BOB, ALICE_IDENTITY);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAs(BOB, ALICE_IDENTITY, oldKeyTicket);
    }

    function test_deployWallet_skipsARotationAtATicketLeaf() public {
        _expectRotationSkipped(sponsor.TICKET_LEAVES(), sponsor);
    }

    function test_deployWallet_skipsARotationSignedForAnotherSponsor() public {
        _expectRotationSkipped(62, _deploySponsor());
    }

    function test_deployWallet_skipsARotationNamingAnUnsignedKey() public {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        SHRINCS.SigningKey memory attacker = _keygen("attacker-key");
        UXMSS.Signature memory ticket = _ticketFrom(
            attacker,
            ALICE,
            ALICE_IDENTITY
        );
        ICreationFeeSponsor.Rotation[] memory rotations = _oneRotation(
            _rotation(ticketKey, 62, next, sponsor)
        );
        rotations[0].pkSeed = attacker.statefulPkSeed;
        rotations[0].root = attacker.statefulRoot;

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket, rotations);
    }

    function _expectRotationSkipped(
        uint32 leaf,
        CreationFeeSponsor signedFor
    ) internal {
        SHRINCS.SigningKey memory next = _keygen("next-key");
        UXMSS.Signature memory ticket = _ticketFrom(
            next,
            ALICE,
            ALICE_IDENTITY
        );
        ICreationFeeSponsor.Rotation[] memory rotations = _oneRotation(
            _rotation(ticketKey, leaf, next, signedFor)
        );

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket, rotations);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedToAnotherUser()
        public
    {
        UXMSS.Signature memory aliceTicket = _ticket(1, ALICE, ALICE_IDENTITY);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAs(BOB, ALICE_IDENTITY, aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherIdentity()
        public
    {
        UXMSS.Signature memory aliceTicket = _ticket(1, ALICE, ALICE_IDENTITY);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, keccak256("other identity"), aliceTicket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedOnAnotherChain()
        public
    {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        vm.chainId(block.chainid + 1);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAs(ALICE, ALICE_IDENTITY, ticket);
    }

    function test_deployWallet_revertsWhen_ticketWasIssuedForAnotherSponsor()
        public
    {
        UXMSS.Signature memory ticket = _ticket(1, ALICE, ALICE_IDENTITY);
        CreationFeeSponsor otherSponsor = _deploySponsor();
        vm.deal(address(otherSponsor), SPONSOR_BALANCE);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        vm.prank(ALICE);
        otherSponsor.deployWallet(
            ALICE_IDENTITY,
            IMPL_INDEX,
            PAYLOAD,
            ticket,
            _noRotations()
        );
    }

    function test_deployWallet_revertsWhen_ticketUsesARotationLeaf() public {
        UXMSS.Signature memory ticket = _ticket(
            sponsor.TICKET_LEAVES() + 1,
            ALICE,
            ALICE_IDENTITY
        );

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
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
