// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/SHRINCS.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/UXMSS.sol";
import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {ICreationFeeSponsor} from "../../../contracts/interfaces/ICreationFeeSponsor.sol";

contract CreationFeeSponsor_rotationBatchGas is CreationFeeSponsorTest {
    uint256 internal constant PENDING_ROTATIONS = 24;
    uint256 internal constant TX_GAS_CAP = 1 << 24;
    uint256 internal constant TX_BASE_GAS = 21_000;
    uint256 internal constant TX_SIZE_LIMIT = 128 * 1024;
    uint256 internal constant TX_SIZE_HEADROOM = 1024;

    function _ticketKeySeed() internal pure override returns (bytes memory) {
        return "sponsor-batch-ticket-key";
    }

    function test_simulation_deployWalletWith24RotationsFitsOneTransaction()
        public
    {
        (
            ICreationFeeSponsor.Rotation[] memory rotations,
            SHRINCS.SigningKey memory last
        ) = _rotationChain();
        UXMSS.Signature memory ticket = _signTicket(
            last,
            sponsor.TICKET_LEAVES(),
            sponsor.ticketMessage(ALICE, ALICE_IDENTITY)
        );
        bytes memory callData = abi.encodeCall(
            ICreationFeeSponsor.deployWallet,
            (ALICE_IDENTITY, IMPL_INDEX, PAYLOAD, ticket, rotations)
        );

        vm.prank(ALICE);
        (bool ok, ) = address(sponsor).call(callData);

        _assertFitsOneTransaction("deployWallet with 24 rotations", callData);
        assertTrue(ok);
        assertEq(sponsor.root(), last.statefulRoot);
    }

    function test_simulation_rotateWith24RotationsFitsOneTransaction() public {
        (
            ICreationFeeSponsor.Rotation[] memory rotations,
            SHRINCS.SigningKey memory last
        ) = _rotationChain();
        bytes memory callData = abi.encodeCall(
            ICreationFeeSponsor.rotate,
            (rotations)
        );

        vm.prank(BOB);
        (bool ok, ) = address(sponsor).call(callData);

        _assertFitsOneTransaction("rotate with 24 rotations", callData);
        assertTrue(ok);
        assertEq(sponsor.root(), last.statefulRoot);
    }

    function _rotationChain()
        internal
        view
        returns (
            ICreationFeeSponsor.Rotation[] memory rotations,
            SHRINCS.SigningKey memory current
        )
    {
        rotations = new ICreationFeeSponsor.Rotation[](PENDING_ROTATIONS);
        current = ticketKey;
        for (uint256 i; i < PENDING_ROTATIONS; ++i) {
            SHRINCS.SigningKey memory next = _keygen(
                abi.encodePacked("sponsor-batch-key-", i)
            );
            rotations[i] = _rotation(current, 64, next, sponsor);
            current = next;
        }
    }

    function _assertFitsOneTransaction(
        string memory label,
        bytes memory callData
    ) internal {
        uint256 execution = vm.lastCallGas().gasTotalUsed;
        uint256 tokens = _calldataTokens(callData);
        uint256 standard = TX_BASE_GAS + 4 * tokens + execution;
        uint256 floor = TX_BASE_GAS + 10 * tokens;
        uint256 txGas = standard > floor ? standard : floor;
        emit log_named_uint(
            string.concat(label, ": calldata bytes"),
            callData.length
        );
        emit log_named_uint(string.concat(label, ": execution gas"), execution);
        emit log_named_uint(string.concat(label, ": tx gas"), txGas);
        assertLt(txGas, TX_GAS_CAP);
        assertLt(callData.length + TX_SIZE_HEADROOM, TX_SIZE_LIMIT);
    }

    function _calldataTokens(
        bytes memory callData
    ) internal pure returns (uint256 tokens) {
        for (uint256 i; i < callData.length; ++i) {
            tokens += callData[i] == 0 ? 1 : 4;
        }
    }
}
