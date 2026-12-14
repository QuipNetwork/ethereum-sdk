// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.33;

import {SHRINCSParams} from "shrincs-profile/SHRINCSParams.sol";

/**
 * @title DeployConstants
 * @dev Single source of truth for every LIVE deployment constant: pinned
 *      singleton addresses, contract versions, and CREATE3 salt preimages.
 *      The deploy bases, the numbered entrypoints (`01_DeployFactory`,
 *      `02_DeployShrincs`) and `PredictAddresses` all read from here.
 *
 *      Deliberately NOT covered:
 *      - `script/deprecated/` (sunset WOTS+ family) keeps its own frozen salts.
 *      - `test/script/Deploy.t.sol` keeps independent literal copies as a
 *        tripwire — a drift here fails its address asserts.
 *
 *      NOTE: the salt strings repeat the version literals on purpose —
 *      `string.concat` is not allowed in constant initializers, and turning
 *      the salts into runtime-composed functions would weaken the "grep for
 *      the exact preimage" property. Keep versions and salts in sync by hand.
 */
library DeployConstants {
    // ── Pinned singletons ────────────────────────────────────────────

    /// Canonical CreateX singleton. Same address on every chain
    /// (Nick's-method presigned deployment).
    address internal constant CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;

    /// The one account every LIVE canonical address derives from (sender-guarded
    /// salts: address = f(CreateX, operator, preimage)).
    ///
    /// PINNED, not read from the environment, on purpose. The scripts also check
    /// `vm.addr(PRIVATE_KEY) == DEPLOY_OPERATOR`, but that only proves the key and
    /// the env var agree with EACH OTHER: a stale or mistyped `DEPLOY_OPERATOR`
    /// plus its matching key predicts, deploys, and self-asserts a perfectly
    /// consistent result — at a DIFFERENT address than the one `DEPLOYMENTS.md`
    /// and the SDK publish. Comparing against this constant is what makes that
    /// failure loud instead of silent.
    ///
    /// Changing it re-derives EVERY live address: bump the constant, re-run
    /// `PredictAddresses`, regenerate the SDK (`make release`), and update
    /// `DEPLOYMENTS.md` + `src/v1/shrincs/addresses.ts` together.
    address internal constant CANONICAL_OPERATOR = 0xc68B64770Da7914DEb0EF238b048a0Bf3B5f6A26;

    /// Canonical CREATE3 address of the deployed `SHRINCS256sKeccak` ERC-7913
    /// verifier (hashsigs-solidity `DEPLOYMENTS.md`), pinned as an immutable by
    /// the ShrincsWallet and ShrincsPaymaster implementation constructors.
    ///
    /// A fresh chain must FIRST run the dep's own CreateX deploys — sibling
    /// before SHRINCS (`SHRINCSVerifier.verifyStateless` reverts on empty sibling
    /// code):
    ///   FOUNDRY_PROFILE=production forge script script/DeploySPHINCSPlusC256sKeccak.s.sol ...
    ///   FOUNDRY_PROFILE=production forge script script/DeploySHRINCS256sKeccak.s.sol ...
    /// (full commands in the dep's `DEPLOYMENTS.md`).
    ///
    /// This is the V5 verifier (`QUIP:SHRINCS256sKeccak:V5.0`, hashsigs-solidity
    /// 0.4.0 — the stateless signature is the fixed `PK ‖ PQ` layout, no ABI
    /// encoding) with its stateless delegate `QUIP:SPHINCSPlusC256sKeccak:V4.0`
    /// (`SPHINCS_PLUS_C_VERIFIER` below). Live on Base Sepolia (84532) and OP
    /// Sepolia (11155420) since 2026-12-07, built from hashsigs-solidity
    /// `b1e33c0` under its production profile; NOT yet on Base mainnet or
    /// Ethereum, where `02_DeployShrincs` refuses to broadcast until
    /// hashsigs-solidity has deployed the pair. The previous pair (V4
    /// `0xF2f9E6D692da41b089c3c261c41509669eEc5567` + V3 sibling
    /// `0xe52707C5D76E2F7c3314cF3dcc340eB9BbAE3864`) accepts only the ABI-encoded
    /// stateless signature and is what every `-beta.3` and earlier implementation
    /// pins; see DEPLOYMENTS.md.
    address internal constant SHRINCS_EXTERNAL_VERIFIER =
        0x650fE657d289F354352243100ae5d5c3cAe214B7;

    /// The identity the pinned verifier must present on chain, from
    /// hashsigs-solidity's `DEPLOYMENTS.md`. `DeployShrincsBase
    /// ._requireExpectedVerifierScheme` checks all of it before any
    /// implementation is deployed: an address alone says nothing about the code
    /// behind it. The codehash is the production-profile runtime codehash, so a
    /// local rebuild under this repo's profile does not reproduce it.
    bytes32 internal constant SHRINCS_EXTERNAL_VERIFIER_CODEHASH =
        0x9c9dd934756e8a205417f75b0cda295d3da7b1a1c422dfeea598184cc9e2d48a;
    bytes32 internal constant SHRINCS_EXTERNAL_VERIFIER_VERSION_TAG =
        keccak256("quip.shrincs-verifier.v5");

    /// The SPHINCSPlusC sibling the verifier delegates stateless verification to.
    /// The verifier pins this address at compile time; it is repeated here so the
    /// deploy can check the sibling's own identity (`verifyStateless` reverts on
    /// empty sibling code, and wrong sibling code is a silent wrong verdict).
    address internal constant SPHINCS_PLUS_C_VERIFIER =
        0xD0bADF4aF24f2CaF2AAf82a31c7296002CcD62e4;
    bytes32 internal constant SPHINCS_PLUS_C_VERIFIER_CODEHASH =
        0xf85c8a48ba654fe1111a0a180f46d29918b640c7e0380898cbcc4c05560a8f70;
    bytes32 internal constant SPHINCS_PLUS_C_VERIFIER_VERSION_TAG =
        keccak256("quip.sphincsplusc-verifier.v4");

    // ── Versions ─────────────────────────────────────────────────────
    //
    // ONE SCHEME, TWO SUFFIXES, applied uniformly:
    //   proxies          V1.0.1        — the public identity of a generation.
    //                                    Plain version, no prerelease suffix:
    //                                    a proxy is just a proxy, code changes
    //                                    happen under it via UUPS.
    //   implementations  V1.0.1-beta.1.N — the churning half. Impls are replaced
    //                                    (new verifier, new code, new vetting),
    //                                    so they carry the prerelease suffix,
    //                                    bumped npm-style (`-beta`, `-beta.1`,
    //                                    `-beta.2`, ...) on every relocation
    //                                    within a generation.
    //
    // Salt strings are OPAQUE preimages — only uniqueness matters, so the split
    // is legibility, not semantics. `V1.0.1` is not "newer than" `V1.0.1-beta.1`;
    // they name different roles.
    //
    // V1.0.1 is a full redeploy of every contract, everywhere. The V1.0.0 /
    // V1.0.0-beta generation (Base mainnet, Base Sepolia, OP Sepolia) was a
    // production-testing deployment and is retired whole: the V4 verifier
    // relocated (SHRINCS_EXTERNAL_VERIFIER above), the WalletFactory code
    // changed since the 2026-08-03 deploy (e3r commitment-bound deploy salts,
    // deploy authorization, codehash deprecation), and rather than upgrade the
    // old proxies in place we move the proxies too, so every wallet address
    // derives fresh from the new factory. Impls start at `-beta.1`, not
    // `-beta`: `QUIP:ShrincsPaymaster:Impl:V1.0.1-beta:` was already consumed
    // on the testnets, and the suffix is kept uniform across impls. CREATE3 ignores
    // initcode and `CreateXHelpers` skips an occupied address, so every retired
    // preimage must never be reused — see DEPLOYMENTS.md.
    //
    // `-beta.2` (Shrincs impls only): the spent-tree registries fix (a stateful
    // or stateless tree can never be re-installed on a wallet/paymaster —
    // INVARIANTS §25). Storage is ERC-7201 append-only, so the proxies stay put
    // and `02_DeployShrincs` upgrades them in place on chains that already hold
    // the generation; on a fresh chain (Base mainnet) it lands as the first
    // impl. The WalletFactory code did not change, so its impl salt stays at
    // `-beta.1`. Retired impl addresses live in DEPLOYMENTS.md.
    //
    // `-beta.3` (Shrincs impls only): the audit-fix generation — four-tree
    // ERC-1271 isolation (the 1271 key is a full bundle spent in the tree
    // registries), two-party `transferOwnership` with recipient acceptance,
    // renounce disabled, the codeless-verifier constructor check, and the
    // never-revert framing envelopes (INVARIANTS §19). Storage stays
    // ERC-7201 append-only (`erc1271StatelessCommitment` was renamed in place
    // to `erc1271PublicKeyCommitment`, same slot; `spentStatefulTrees` /
    // `spentStatelessTrees` appended), so once again the proxies stay put and
    // `02_DeployShrincs` upgrades the paymaster proxy in place from `-beta.2`.
    // The WalletFactory changed by one line (`vetImplementation` checks code
    // length instead of codehash) but is NOT rolled here: the deploy has no
    // in-place path for the factory proxy, and the old check still vets the
    // new wallet impl. Its impl salt stays at `-beta.1`.
    //
    // `-beta.4` (Shrincs impls only): the hashsigs-solidity 0.4.0 generation.
    // Both impls pin the V5 verifier (SHRINCS_EXTERNAL_VERIFIER above), and the
    // wallet's stateless signatures and ERC-1271 envelope move to the fixed
    // layout (INVARIANTS §19). The verifier is a constructor immutable and
    // CREATE3 ignores constructor args, so an impl pinning a different verifier
    // MUST take a new salt: the `-beta.3` addresses already hold code pinning
    // the V4 verifier on every chain. Storage is unchanged, so the proxies stay
    // put and `02_DeployShrincs` upgrades the paymaster proxy in place.

    string internal constant PROXY_VERSION = "V1.0.1";
    string internal constant IMPL_VERSION = "V1.0.1-beta.4";

    /// The retired ShrincsPaymaster implementations — the ONLY implementations
    /// `02_DeployShrincs` is allowed to upgrade the paymaster proxy away from.
    /// Each is the same address on every chain of this generation
    /// (sender-guarded CREATE3) and is published in the retired table in
    /// DEPLOYMENTS.md. An implementation slot that is neither this build's impl
    /// nor one of these is unknown to this build, so the deploy refuses rather
    /// than overwrite it (re-running an older checkout would otherwise
    /// downgrade a live proxy). Add a predecessor here — never widen the check
    /// — when a later generation supersedes `-beta.4`.
    ///
    /// `-beta.1`: superseded 2026-08-28; no chain still runs it (testnets were
    /// upgraded in place, Base mainnet landed fresh at `-beta.2`). Kept so a
    /// stranded `-beta.1` proxy would still be upgradable.
    address internal constant RETIRED_SHRINCS_PAYMASTER_IMPL_BETA1 =
        0xD0C56265b942160bb4470077f65123EE34E0Ee93;
    /// `-beta.2`: the impl every live paymaster proxy (Base mainnet, Base
    /// Sepolia, OP Sepolia) delegates to before the `-beta.3` upgrade.
    address internal constant RETIRED_SHRINCS_PAYMASTER_IMPL_BETA2 =
        0x5E4E4003118a0F8825494D76E86Db2ed654992d2;
    /// `-beta.3`: the impl the Base mainnet, Ethereum and Base Sepolia paymaster
    /// proxies delegate to before the `-beta.4` upgrade. It pins the V4 verifier.
    address internal constant RETIRED_SHRINCS_PAYMASTER_IMPL_BETA3 =
        0xAd31002F1a0ea4A1DbBA827b1eF0f15e9FF86Ca4;

    // ── Salt preimages (sender-guarded CreateX CREATE3) ──────────────
    // The deployed address is a function of (CreateX, DEPLOY_OPERATOR,
    // preimage) — identical on every chain for the same operator.

    string internal constant FACTORY_IMPL_SALT = "QUIP:WalletFactory:Impl:V1.0.1-beta.1";
    string internal constant FACTORY_PROXY_SALT = "QUIP:WalletFactory:Proxy:V1.0.1";

    // (No PROFILE_TAG on proxy salts: an ERC-1967 proxy is scheme-agnostic —
    // schemes change under it via impl deploys.)
    string internal constant SHRINCS_PAYMASTER_PROXY_SALT =
        "QUIP:ShrincsPaymaster:Proxy:V1.0.1";

    string internal constant CREATION_FEE_SPONSOR_SALT = "QUIP:CreationFeeSponsor:V1.0.1";

    /// Both implementation salts bind the verifier scheme identifier — the
    /// constant `PROFILE_TAG()` the deployed verifier exposes to differentiate
    /// cryptographic schemes (== `SHRINCSParams.PROFILE_ID`, the hash of
    /// "shrincs-256s-keccak" under this build's `shrincs-profile/` remapping).
    /// The impls hard-pin the verifier as an immutable, so an impl built against
    /// a different scheme MUST land at a different CREATE3 address; folding the
    /// tag into the salt makes that structural instead of relying on a manual
    /// version bump. `DeployShrincsBase._requireExpectedVerifierScheme`
    /// cross-checks the live verifier at deploy time.
    function shrincsWalletSalt() internal pure returns (bytes memory) {
        return abi.encodePacked("QUIP:ShrincsWallet:Impl:V1.0.1-beta.4:", SHRINCSParams.PROFILE_ID);
    }

    function shrincsPaymasterImplSalt() internal pure returns (bytes memory) {
        return abi.encodePacked(
            "QUIP:ShrincsPaymaster:Impl:V1.0.1-beta.4:", SHRINCSParams.PROFILE_ID
        );
    }
}
