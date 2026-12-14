// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Test} from "forge-std-1.14.0/Test.sol";
import {SHRINCS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/SHRINCS.sol";
import {UXMSS} from "@quip.network/hashsigs-solidity-0.4.0/contracts/UXMSS.sol";
import {SHRINCSTestSigner} from "@quip.network/hashsigs-solidity-0.4.0/test/helpers/SHRINCSTestSigner.sol";
import {LibClone} from "solady-0.1.26/src/utils/LibClone.sol";
import {WalletFactory} from "../../contracts/WalletFactory.sol";
import {IWalletFactory} from "../../contracts/interfaces/IWalletFactory.sol";
import {CreationFeeSponsor} from "../../contracts/CreationFeeSponsor.sol";
import {ICreationFeeSponsor} from "../../contracts/interfaces/ICreationFeeSponsor.sol";
import {MockWallet} from "../mocks/MockWallet.sol";

contract CreationFeeSponsorTest is Test {
    WalletFactory public factory;
    CreationFeeSponsor public sponsor;

    address public FACTORY_ADMIN = makeAddr("factoryAdmin");
    address public ALICE = makeAddr("alice");
    address public BOB = makeAddr("bob");
    address public OWNER = makeAddr("sponsorOwner");
    SHRINCS.SigningKey internal ticketKey;

    uint256 public constant CREATION_FEE = 0.0004 ether;
    uint256 public constant SPONSOR_BALANCE = 1 ether;
    uint256 public constant IMPL_INDEX = 0;
    bytes32 public constant ALICE_IDENTITY = keccak256("alice identity");
    bytes public constant PAYLOAD = hex"c0ffee";
    uint32 public constant KEY_LEAVES = 64;

    function setUp() public virtual {
        WalletFactory factoryImpl = new WalletFactory(1 ether);
        factory = WalletFactory(
            payable(LibClone.deployERC1967(address(factoryImpl)))
        );
        factory.initialize(payable(FACTORY_ADMIN));
        MockWallet walletImplementation = new MockWallet();
        vm.startPrank(FACTORY_ADMIN);
        factory.vetImplementation(address(walletImplementation));
        factory.setCreationFee(CREATION_FEE);
        vm.stopPrank();

        ticketKey = _keygen(_ticketKeySeed());
        sponsor = _deploySponsor();
        vm.deal(address(sponsor), SPONSOR_BALANCE);
        vm.deal(ALICE, 1 ether);
    }

    function test_setUp() public view {
        assertEq(sponsor.MAX_SIGNATURES(), KEY_LEAVES);
    }

    function _ticketKeySeed() internal pure virtual returns (bytes memory) {
        return "sponsor-ticket-key";
    }

    function _keygen(
        bytes memory seed
    ) internal view returns (SHRINCS.SigningKey memory key) {
        bool ok;
        (key, , ok) = SHRINCSTestSigner.keygen(seed, KEY_LEAVES);
        require(ok, "ticket keygen failed");
    }

    function _deploySponsor() internal returns (CreationFeeSponsor) {
        return
            new CreationFeeSponsor(
                IWalletFactory(address(factory)),
                OWNER,
                ticketKey.statefulPkSeed,
                ticketKey.statefulRoot
            );
    }

    function _signTicket(
        SHRINCS.SigningKey memory key,
        uint32 leaf,
        bytes32 message
    ) internal view returns (UXMSS.Signature memory ticket) {
        (SHRINCS.Signature memory sig, bool ok) = SHRINCSTestSigner
            .signStatefulRawAtLeaf(key, leaf, abi.encodePacked(message));
        require(ok, "ticket sign failed");
        ticket = UXMSS.Signature({
            randomizer: sig.randomizer,
            counter: sig.counter,
            chains: sig.chains,
            authPath: sig.authPath
        });
    }

    function _ticket(
        uint32 leaf,
        address user,
        bytes32 commitment
    ) internal view returns (UXMSS.Signature memory) {
        return
            _signTicket(
                ticketKey,
                leaf,
                sponsor.ticketMessage(user, commitment)
            );
    }

    function _rotation(
        SHRINCS.SigningKey memory from,
        uint32 leaf,
        SHRINCS.SigningKey memory to,
        CreationFeeSponsor target
    ) internal view returns (ICreationFeeSponsor.Rotation memory) {
        return
            ICreationFeeSponsor.Rotation({
                pkSeed: to.statefulPkSeed,
                root: to.statefulRoot,
                signature: _signTicket(
                    from,
                    leaf,
                    target.rotationMessage(
                        from.statefulRoot,
                        to.statefulPkSeed,
                        to.statefulRoot
                    )
                )
            });
    }
}
