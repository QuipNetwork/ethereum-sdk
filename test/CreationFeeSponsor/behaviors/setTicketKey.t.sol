// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/SHRINCS.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/UXMSS.sol";
import {Ownable} from "solady-0.1.26/src/auth/Ownable.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {ICreationFeeSponsor} from "../../../contracts/interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor_setTicketKey is CreationFeeSponsorTest {
    function _aliceTicket(
        SHRINCS.SigningKey memory key
    ) internal view returns (UXMSS.Signature memory) {
        return
            _signTicket(key, 1, sponsor.ticketMessage(ALICE, ALICE_IDENTITY));
    }

    function _deployAsAlice(
        UXMSS.Signature memory ticket
    ) internal returns (address) {
        vm.prank(ALICE);
        return
            sponsor.deployWallet(
                ALICE_IDENTITY,
                IMPL_INDEX,
                PAYLOAD,
                ticket,
                new ICreationFeeSponsor.Rotation[](0)
            );
    }

    function _setTicketKeyAsOwner(SHRINCS.SigningKey memory key) internal {
        vm.prank(OWNER);
        sponsor.setTicketKey(key.statefulPkSeed, key.statefulRoot);
    }

    function test_setTicketKey_acceptsTicketsUnderTheNewKey() public {
        SHRINCS.SigningKey memory recovery = _keygen("recovery-key");

        _setTicketKeyAsOwner(recovery);

        assertEq(sponsor.pkSeed(), recovery.statefulPkSeed);
        assertEq(sponsor.root(), recovery.statefulRoot);
        assertTrue(_deployAsAlice(_aliceTicket(recovery)).code.length > 0);
    }

    function test_setTicketKey_rejectsTicketsUnderTheOldKey() public {
        _setTicketKeyAsOwner(_keygen("recovery-key"));

        UXMSS.Signature memory oldTicket = _aliceTicket(ticketKey);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAsAlice(oldTicket);
    }

    function test_setTicketKey_emitsKeyRotated() public {
        SHRINCS.SigningKey memory recovery = _keygen("recovery-key");

        vm.expectEmit(true, true, false, false, address(sponsor));
        emit ICreationFeeSponsor.KeyRotated(
            ticketKey.statefulRoot,
            recovery.statefulRoot
        );
        _setTicketKeyAsOwner(recovery);
    }

    function test_setTicketKey_overridesARotationToAnAttackerKey() public {
        SHRINCS.SigningKey memory attacker = _keygen("attacker-key");
        SHRINCS.SigningKey memory recovery = _keygen("recovery-key");
        ICreationFeeSponsor.Rotation[]
            memory rotations = new ICreationFeeSponsor.Rotation[](1);
        rotations[0] = _rotation(ticketKey, 64, attacker, sponsor);
        sponsor.rotate(rotations);
        assertEq(sponsor.root(), attacker.statefulRoot);

        _setTicketKeyAsOwner(recovery);

        UXMSS.Signature memory attackerTicket = _aliceTicket(attacker);

        vm.expectRevert(ICreationFeeSponsor.InvalidTicket.selector);
        _deployAsAlice(attackerTicket);
    }

    function test_setTicketKey_revertsWhen_callerIsNotTheOwner() public {
        SHRINCS.SigningKey memory attacker = _keygen("attacker-key");

        vm.expectRevert(Ownable.Unauthorized.selector);
        vm.prank(BOB);
        sponsor.setTicketKey(attacker.statefulPkSeed, attacker.statefulRoot);
    }
}
