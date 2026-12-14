// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {CreationFeeSponsorTest} from "../CreationFeeSponsor.t.sol";
import {CreationFeeSponsor} from "../../../contracts/CreationFeeSponsor.sol";

contract CreationFeeSponsor_rotationMessage is CreationFeeSponsorTest {
    function test_rotationMessage_matchesThePinnedVector() public {
        address pinnedSponsor = 0x5FbDB2315678afecb367f032d93F642f64180aa3;
        deployCodeTo(
            "CreationFeeSponsor.sol:CreationFeeSponsor",
            abi.encode(address(factory), OWNER, bytes32(0), bytes32(0)),
            pinnedSponsor
        );

        assertEq(
            CreationFeeSponsor(payable(pinnedSponsor)).rotationMessage(
                0xfd1cfd4aad61b220127af5536323d6f203d58e97e2cd803a2a9bfd3b95db57cc,
                0x76cee32afa964a5c1207b253f61c61d84ef0993f2ea2497d2ecb080111cafc02,
                0x0216ba814197c74ef88aa828813557217d9d609d66e712eeacde58cd27eeb5fe
            ),
            0x745f972b77829718d60ee4da3f14da241b74aa8d2f087773cd5a8c8d961b0181
        );
    }
}
