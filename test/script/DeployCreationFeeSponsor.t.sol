// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {Test} from "forge-std-1.14.0/Test.sol";
import {CreationFeeSponsor} from "../../contracts/CreationFeeSponsor.sol";
import {DeployConstants} from "../../script/Constants.sol";
import {DeployFactoryBase} from "../../script/DeployFactoryBase.sol";
import {DeployCreationFeeSponsorBase, SponsorParams} from "../../script/DeployCreationFeeSponsorBase.sol";

contract DeploySponsorHarness is DeployFactoryBase, DeployCreationFeeSponsorBase {
    function factory(address operator, uint256 pk, address owner) public returns (address) {
        return _deployFactoryViaCreateX(operator, pk, owner, 1e16);
    }

    function sponsor(address operator, uint256 pk, SponsorParams memory params) public returns (address) {
        return _deploySponsorViaCreateX(operator, pk, params);
    }

    function predictSponsor(address operator, string memory saltLabel) public pure returns (address) {
        return _predictCreateX(operator, bytes(saltLabel));
    }

    function createx() public pure returns (address) {
        return CREATEX;
    }
}

contract DeployCreationFeeSponsorTest is Test {
    uint256 internal constant PK = uint256(keccak256("quip.deploy.sponsor.test.operator"));
    address internal constant QUIP_ACCOUNT = address(0xA11CE);
    bytes32 internal constant PK_SEED = keccak256("pkSeed");
    bytes32 internal constant ROOT = keccak256("root");

    address internal operator;
    DeploySponsorHarness internal h;

    function setUp() public {
        operator = vm.addr(PK);
        vm.deal(operator, 100 ether);
        h = new DeploySponsorHarness();
        address createxAddr = h.createx();
        vm.etch(
            createxAddr, vm.getCode("dependencies/pcaversaccio-createx-1.0.0/artifacts/src/CreateX.sol/CreateX.json")
        );
        (bool ok, bytes memory runtime) = createxAddr.call("");
        require(ok, "CreateX constructor-at-address failed");
        vm.etch(createxAddr, runtime);
    }

    function _params(bytes32 pkSeed, bytes32 root) internal pure returns (SponsorParams memory) {
        return SponsorParams({
            owner: QUIP_ACCOUNT, pkSeed: pkSeed, root: root, saltLabel: DeployConstants.CREATION_FEE_SPONSOR_SALT
        });
    }

    function test_deploy_landsAtPredictedAddressWithConstructorState() public {
        address factory = h.factory(operator, PK, operator);

        address sponsor = h.sponsor(operator, PK, _params(PK_SEED, ROOT));

        assertEq(sponsor, h.predictSponsor(operator, DeployConstants.CREATION_FEE_SPONSOR_SALT));
        CreationFeeSponsor deployed = CreationFeeSponsor(payable(sponsor));
        assertEq(address(deployed.FACTORY()), factory);
        assertEq(deployed.owner(), QUIP_ACCOUNT);
        assertEq(deployed.pkSeed(), PK_SEED);
        assertEq(deployed.root(), ROOT);
    }

    function test_deploy_addressIgnoresKeyMaterial() public {
        h.factory(operator, PK, operator);
        uint256 snapshot = vm.snapshotState();
        address first = h.sponsor(operator, PK, _params(PK_SEED, ROOT));
        vm.revertToState(snapshot);

        address second = h.sponsor(operator, PK, _params(keccak256("other seed"), keccak256("other root")));

        assertEq(first, second);
    }

    function test_deploy_saltLabelSelectsAddress() public {
        h.factory(operator, PK, operator);
        SponsorParams memory params = _params(PK_SEED, ROOT);
        params.saltLabel = "QUIP:CreationFeeSponsor:test";

        address sponsor = h.sponsor(operator, PK, params);

        assertEq(sponsor, h.predictSponsor(operator, "QUIP:CreationFeeSponsor:test"));
        assertTrue(sponsor != h.predictSponsor(operator, DeployConstants.CREATION_FEE_SPONSOR_SALT));
    }

    function test_deploy_revertsWhen_codeAlreadyAtPredictedAddress() public {
        h.factory(operator, PK, operator);
        h.sponsor(operator, PK, _params(PK_SEED, ROOT));

        vm.expectRevert(bytes("CreationFeeSponsor: code already exists at the predicted address"));
        h.sponsor(operator, PK, _params(PK_SEED, ROOT));
    }

    function test_deploy_revertsWhen_factoryNotDeployed() public {
        vm.expectRevert(bytes("CreationFeeSponsor: WalletFactory proxy not deployed on this chain"));
        h.sponsor(operator, PK, _params(PK_SEED, ROOT));
    }

    function test_deploy_revertsWhen_broadcasterIsNotOperator() public {
        h.factory(operator, PK, operator);
        uint256 strangerPk = uint256(keccak256("stranger"));

        vm.expectRevert(bytes("CreationFeeSponsor: broadcaster is not DEPLOY_OPERATOR"));
        h.sponsor(operator, strangerPk, _params(PK_SEED, ROOT));
    }
}
