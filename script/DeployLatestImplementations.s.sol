// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {console} from "forge-std-1.14.0/Script.sol";
import {DeployConstants} from "./Constants.sol";
import {DeployFactoryBase} from "./DeployFactoryBase.sol";
import {DeployShrincsBase} from "./DeployShrincsBase.sol";
import {IVettingFactory} from "./DeployHelpers.sol";

/**
 * @title DeployLatestImplementations
 * @dev Rolls this build's Shrincs implementations onto a chain where the
 *      WalletFactory is NOT owned by the deploy operator (Base and Ethereum
 *      mainnet: a Safe owns it). `02_DeployShrincs` cannot run there — it vets
 *      in the same run, and vetting is `onlyOwner`.
 *
 *      What it does, all through CreateX with the sender-guarded salts:
 *        1. Deploys the ShrincsWallet implementation. It is NOT vetted here.
 *        2. Deploys the ShrincsPaymaster implementation and, when the
 *           broadcast key owns the paymaster proxy, upgrades the proxy to it
 *           in place (otherwise prints the upgrade call for the proxy owner).
 *        3. Prints the `vetImplementation` transaction the factory owner must
 *           send. Until it does, the wallet implementation is inert and
 *           `latestWalletImpl` is unchanged.
 *
 *      Idempotent: existing deploys are skipped, and a wallet implementation
 *      that is already vetted is reported as such.
 *
 *      The WalletFactory is located EXCLUSIVELY at its canonical address,
 *      derived from (CreateX, DEPLOY_OPERATOR, proxy salt). There is no env
 *      override, for the reason given in `02_DeployShrincs`.
 *
 * Usage:
 *   forge script script/DeployLatestImplementations.s.sol --rpc-url $RPC --broadcast --verify
 *
 * Environment (same as `02_DeployShrincs`):
 *   PRIVATE_KEY                     - DEPLOY_OPERATOR's key
 *   DEPLOY_OPERATOR                 - Canonical deploy operator (sender-guarded salts)
 *   SHRINCS_PAYMASTER_OWNER         - ShrincsPaymaster proxy owner
 *   SHRINCS_VERIFIER_PUBLIC_KEY     - abi-encoded SHRINCS.PublicKey bundle; only
 *                                     used if the paymaster proxy does not exist yet
 *   SHRINCS_VERIFIER_HASH_SUITE     - Optional; defaults to the keccak suite id
 */
contract DeployLatestImplementations is DeployShrincsBase, DeployFactoryBase {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address operator = vm.envAddress("DEPLOY_OPERATOR");

        // Fail fast, in the same order and for the same reasons as 02_DeployShrincs.
        require(
            operator == DeployConstants.CANONICAL_OPERATOR,
            "DEPLOY_OPERATOR is not the canonical operator"
        );
        require(vm.addr(pk) == operator, "PRIVATE_KEY is not DEPLOY_OPERATOR's key");
        require(CREATEX.code.length > 0, "CreateX not deployed on this chain");

        address factory = _predictCreateX(operator, bytes(DeployConstants.FACTORY_PROXY_SALT));
        require(
            factory.code.length > 0,
            "WalletFactory not found at canonical address - run 01_DeployFactory first"
        );
        require(
            vm.load(factory, ERC1967_IMPL_SLOT) != bytes32(0),
            "canonical factory address does not host an ERC-1967 proxy"
        );

        IVettingFactory f = IVettingFactory(factory);
        address factoryOwner = f.owner();

        console.log("=== DeployLatestImplementations ===");
        console.log("CreateX:        ", CREATEX);
        console.log("Deploy operator:", operator);
        console.log("WalletFactory (canonical, derived):", factory);
        console.log("WalletFactory owner:               ", factoryOwner);

        address impl = _deployShrincsImpl(operator, pk, factory);
        address paymaster = _deployShrincsPaymaster(operator, pk, _shrincsVerifierFromEnv());

        console.log("=== DeployLatestImplementations done ===");
        console.log("ShrincsWallet impl:     ", impl);
        console.log("ShrincsPaymaster proxy: ", paymaster);
        console.log("ShrincsPaymaster impl:  ", _erc1967Impl(paymaster));
        console.log("latestWalletImpl (now): ", f.latestWalletImpl());

        if (f.getVettedCodeIndex(impl.codehash) != NOT_VETTED) {
            console.log("ShrincsWallet impl is already vetted. Nothing left for the factory owner.");
            return;
        }
        console.log("ShrincsWallet impl is NOT vetted. The factory owner must send:");
        console.log("  from (factory owner):", factoryOwner);
        console.log("  to (WalletFactory):  ", factory);
        console.log("  value:                0");
        console.log("  function:             vetImplementation(address)");
        console.log("  impl argument:       ", impl);
        console.log("  calldata:");
        console.logBytes(abi.encodeCall(IVettingFactory.vetImplementation, (impl)));
        console.log("Vetting makes this impl latestWalletImpl: new wallets are created on it from then on.");
    }
}
