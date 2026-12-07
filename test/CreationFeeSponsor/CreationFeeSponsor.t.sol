// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Test} from "forge-std-1.14.0/Test.sol";
import {LibClone} from "solady-0.1.26/src/utils/LibClone.sol";
import {WalletFactory} from "../../contracts/WalletFactory.sol";
import {IWalletFactory} from "../../contracts/interfaces/IWalletFactory.sol";
import {CreationFeeSponsor} from "../../contracts/CreationFeeSponsor.sol";
import {MockOwnerRecordingWallet} from "../mocks/MockOwnerRecordingWallet.sol";

contract CreationFeeSponsorTest is Test {
    WalletFactory public factory;
    CreationFeeSponsor public sponsor;

    address public FACTORY_ADMIN = makeAddr("factoryAdmin");
    address public ALICE = makeAddr("alice");
    address public BOB = makeAddr("bob");
    address public OWNER;
    uint256 public OWNER_KEY;

    uint256 public constant CREATION_FEE = 0.0004 ether;
    uint256 public constant SPONSOR_BALANCE = 1 ether;
    uint256 public constant IMPL_INDEX = 0;
    bytes32 public constant ALICE_IDENTITY = keccak256("alice identity");
    bytes public constant PAYLOAD = hex"c0ffee";

    function setUp() public virtual {
        (OWNER, OWNER_KEY) = makeAddrAndKey("sponsorOwner");

        WalletFactory factoryImpl = new WalletFactory(1 ether);
        factory = WalletFactory(
            payable(LibClone.deployERC1967(address(factoryImpl)))
        );
        factory.initialize(payable(FACTORY_ADMIN));
        MockOwnerRecordingWallet walletImplementation = new MockOwnerRecordingWallet();
        vm.startPrank(FACTORY_ADMIN);
        factory.vetImplementation(address(walletImplementation));
        factory.setCreationFee(CREATION_FEE);
        vm.stopPrank();

        sponsor = new CreationFeeSponsor(
            IWalletFactory(address(factory)),
            OWNER
        );
        vm.deal(address(sponsor), SPONSOR_BALANCE);
        vm.deal(ALICE, 1 ether);
    }

    function test_setUp() public view virtual {
        assertEq(sponsor.owner(), OWNER);
        assertEq(address(sponsor.FACTORY()), address(factory));
        assertEq(address(sponsor).balance, SPONSOR_BALANCE);
        assertEq(factory.creationFee(), CREATION_FEE);
    }

    function _expectedTicketDigest(
        address sponsorAddress,
        address user,
        bytes32 commitment
    ) internal view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(
                    "\x19Ethereum Signed Message:\n32",
                    keccak256(
                        abi.encode(
                            block.chainid,
                            sponsorAddress,
                            user,
                            commitment
                        )
                    )
                )
            );
    }

    function _ticket(
        uint256 signerKey,
        address user,
        bytes32 commitment
    ) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(
            signerKey,
            _expectedTicketDigest(address(sponsor), user, commitment)
        );
        return abi.encodePacked(r, s, v);
    }
}
