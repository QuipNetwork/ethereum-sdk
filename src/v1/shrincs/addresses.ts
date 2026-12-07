// Copyright (C) 2025 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  type Address,
  type Hex,
  encodeAbiParameters,
  keccak256,
  toHex,
} from "viem";

import {
  CANONICAL_ENTRYPOINT_V07,
  CHAIN_IDS,
  computeCreate3Address,
} from "../addresses.js";
import { UnsupportedNetworkError } from "../errors.js";

// Chain ids and the canonical EntryPoint are shared with the v1 SDK.
export { CANONICAL_ENTRYPOINT_V07, CHAIN_IDS } from "../addresses.js";

/// Per-chain Shrincs deployment handles. The EntryPoint is the canonical
/// ERC-4337 v0.7 singleton; the Shrincs handles are deterministic CREATE3
/// addresses (see below).
export interface ShrincsNetworkAddresses {
  EntryPoint: Address;
  /// ShrincsWallet implementation singleton — the vetted code the WalletFactory
  /// clones per user (parallel to `WOTSPlusImplementation`).
  ShrincsWalletImplementation: Address;
  /// Canonical ShrincsPaymaster (UUPS proxy) — the sponsorship address operators
  /// fund and the SDK's `ShrincsPaymasterClient` points at.
  ShrincsPaymaster: Address;
  /// ShrincsPaymaster implementation (UUPS upgrade target; rarely referenced
  /// directly by consumers).
  ShrincsPaymasterImpl: Address;
  /// The external `SHRINCS256sKeccak` ERC-7913 verifier both implementations
  /// pin as an immutable and delegate all signature crypto to. Deployed by
  /// hashsigs-solidity's own CreateX-based CREATE3 scripts (its
  /// `DEPLOYMENTS.md`), not this repo — same address on every chain.
  ShrincsVerifier: Address;
}

// Deterministic CREATE3 addresses produced by `script/PredictAddresses.s.sol`.
// Shrincs contracts deploy straight through the CreateX singleton with
// SENDER-GUARDED salts, so each address is a function of (CreateX,
// CANONICAL_OPERATOR, salt preimage) — not the bytecode — and is identical on
// every chain reached by the same operator.
//
// Salt scheme: proxies are `V1.0.1` (the generation's public identity),
// implementations are `V1.0.1-beta.N` (replaced as code changes; `-beta.4` is
// the current one). The implementation preimages additionally bind the verifier
// SCHEME tag —
// `"QUIP:ShrincsWallet:Impl:V1.0.1-beta.4:" ‖ PROFILE_ID` and the paymaster-impl
// analog, where PROFILE_ID = keccak256("shrincs-256s-keccak") is the deployed
// verifier's constant `PROFILE_TAG()` — so implementations pinned to a different
// cryptographic scheme land at different addresses. Proxy preimages carry no
// tag; an ERC-1967 proxy is scheme-agnostic.
//
// NOTE: THIS IS THE V1.0.1 GENERATION — live on Base Sepolia and OP Sepolia since
// 2026-08-27, Base mainnet since 2026-08-28 and Ethereum since 2026-09-17. It
// is a full redeploy of every contract: hashsigs-solidity MR !26 (raw signatures
// bound to the full public-key commitment) relocated `SHRINCS256sKeccak` to
// the V4 address below, the WalletFactory code changed, and the V1.0.0
// generation — live on Base mainnet, Base Sepolia and OP Sepolia against the
// V2 verifier `0xE6F2970bA30d59e8288b7007bA755828372457c3` (factory proxy
// `0xdCD90563…`, wallet impl `0x33d39491…`, paymaster proxy `0x077C0691…`) —
// was a production-testing deployment, retired whole rather than upgraded in
// place. Every wallet address derives from the factory proxy, so wallets move
// with it — see DEPLOYMENTS.md. One implementation address always means one
// verifier on every chain: CREATE3 ignores constructor args, so a per-chain
// verifier would put DIFFERENT code at the SAME impl address. A verifier change
// is therefore a new implementation generation at a new address.
//
// `-beta.4` (hashsigs-solidity 0.4.0) pins the V5 verifier, whose stateless
// signature is the fixed `PK ‖ PQ` layout. It is the generation this SDK build
// encodes for and the `default` entry below. The V5 verifier pair is live on
// Base Sepolia and OP Sepolia only (2026-12-07); Base mainnet and Ethereum
// still run `-beta.3` against the V4 verifier and are listed per chain in
// `NETWORK_ADDRESSES` until the pair and the implementations land there.
//
// Derived for the canonical operator `0xc68B64770Da7914DEb0EF238b048a0Bf3B5f6A26`
// and deployed via `script/02_DeployShrincs.s.sol` (see DEPLOYMENTS.md).

/// The DEPLOYED ShrincsWallet implementation `V1.0.1-beta.2` — the generation
/// wallets created before the `-beta.3` bump still run until they upgrade.
/// Pinned by name so the version resolver can recognize a beta.2 wallet from
/// its installed ERC-1967 pointer. See `versions/`.
export const SHRINCS_WALLET_BETA2_IMPLEMENTATION =
  "0x680840c831c6D147404a0e00edA08a5360564FBC" as Address;
/// The DEPLOYED ShrincsWallet implementation `V1.0.1-beta.3` — what Base
/// mainnet and Ethereum create today, and what every wallet created before
/// `-beta.4` runs until it upgrades. Pins the V4 verifier (ABI-encoded
/// stateless signatures). See `versions/`.
export const SHRINCS_WALLET_BETA3_IMPLEMENTATION =
  "0xc4E4652898bB12C4f0Ba9083829689B1963135E7" as Address;
/// The ShrincsWallet implementation `V1.0.1-beta.4` — the generation this SDK
/// build is compiled against. Pins the V5 verifier (fixed-layout stateless
/// signatures). See `versions/`.
export const SHRINCS_WALLET_BETA4_IMPLEMENTATION =
  "0xF1d46c0D63d4b9E818000A08B8814256Ff6A7683" as Address;

const SHRINCS_PAYMASTER_PROXY =
  "0x430c8c89492E3541e141148Dd7a7D6dD432e5890" as Address;
const SHRINCS_PAYMASTER_IMPL_BETA3 =
  "0xAd31002F1a0ea4A1DbBA827b1eF0f15e9FF86Ca4" as Address;
const SHRINCS_PAYMASTER_IMPL_BETA4 =
  "0x770032699296b77c1D5f6599aC5883D56864AA09" as Address;
/// `QUIP:SHRINCS256sKeccak:V4.0` — ABI-encoded stateless signatures. Pinned by
/// `-beta.3` and earlier implementations.
const SHRINCS_VERIFIER_V4 =
  "0xF2f9E6D692da41b089c3c261c41509669eEc5567" as Address;
/// `QUIP:SHRINCS256sKeccak:V5.0` (hashsigs-solidity 0.4.0) — fixed-layout
/// stateless signatures. Pinned by `-beta.4` implementations. Delegates
/// stateless verification to `QUIP:SPHINCSPlusC256sKeccak:V4.0` at
/// `0xD0bADF4aF24f2CaF2AAf82a31c7296002CcD62e4`.
const SHRINCS_VERIFIER_V5 =
  "0x650fE657d289F354352243100ae5d5c3cAe214B7" as Address;

/// Chains that share the CREATE3-deterministic (chain-independent) Shrincs
/// addresses captured under the `default` entry of `NETWORK_ADDRESSES`.
const SHRINCS_SUPPORTED_CHAIN_IDS: ReadonlySet<number> = new Set<number>([
  CHAIN_IDS.ETHEREUM_MAINNET,
  CHAIN_IDS.SEPOLIA,
  CHAIN_IDS.BASE,
  CHAIN_IDS.BASE_SEPOLIA,
  CHAIN_IDS.OPTIMISM,
  CHAIN_IDS.OPTIMISM_SEPOLIA,
  CHAIN_IDS.MIDL_TESTNET,
]);

/// Domain separator committed inside the full-width V1 identity hash.
/// MUST match Solidity `keccak256("QUIP_SHRINCS_IDENTITY_V1")` byte-for-byte.
export const V1_IDENTITY_DOMAIN = keccak256(toHex("QUIP_SHRINCS_IDENTITY_V1"));

/// Full-width identity commitment binding both key commitments and the intended owner.
/// MUST match on-chain `ShrincsWalletCodec.v1Commitment` byte-for-byte.
export function v1Commitment(
  statefulC: Hex,
  statelessC: Hex,
  owner: Address
): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "address" },
      ],
      [V1_IDENTITY_DOMAIN, statefulC, statelessC, owner]
    )
  );
}

/// Predict the counterfactual SHRINCS wallet address for
/// `(factory, statefulC, statelessC, owner)`. Use this before deploy to know
/// where to prefund. The CREATE3 salt is the V1 commitment, so the address is
/// a function of the two key commitments and the intended owner.
export function getShrincsWalletAddress(
  factoryAddress: Address,
  statefulC: Hex,
  statelessC: Hex,
  owner: Address
): Address {
  return computeCreate3Address(
    factoryAddress,
    v1Commitment(statefulC, statelessC, owner)
  );
}

/// The `-beta.3` generation: live on Base mainnet and Ethereum, where the V5
/// verifier pair is not deployed yet.
const BETA3_GENERATION: ShrincsNetworkAddresses = {
  EntryPoint: CANONICAL_ENTRYPOINT_V07,
  ShrincsWalletImplementation: SHRINCS_WALLET_BETA3_IMPLEMENTATION,
  ShrincsPaymaster: SHRINCS_PAYMASTER_PROXY,
  ShrincsPaymasterImpl: SHRINCS_PAYMASTER_IMPL_BETA3,
  ShrincsVerifier: SHRINCS_VERIFIER_V4,
};

/// Registry keyed by chain id. `default` is the generation this SDK build
/// targets (`-beta.4`), shared by every chain without an entry of its own —
/// CREATE3 addresses are chain-independent. A chain is listed explicitly only
/// while it still runs an earlier generation; delete its entry when
/// `02_DeployShrincs` has landed `-beta.4` there.
export const NETWORK_ADDRESSES: Record<number | "default", ShrincsNetworkAddresses> = {
  default: {
    EntryPoint: CANONICAL_ENTRYPOINT_V07,
    ShrincsWalletImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
    ShrincsPaymaster: SHRINCS_PAYMASTER_PROXY,
    ShrincsPaymasterImpl: SHRINCS_PAYMASTER_IMPL_BETA4,
    ShrincsVerifier: SHRINCS_VERIFIER_V5,
  },
  [CHAIN_IDS.ETHEREUM_MAINNET]: BETA3_GENERATION,
  [CHAIN_IDS.BASE]: BETA3_GENERATION,
};

/// Resolve the Shrincs addresses for `chainId`. Undefined → default;
/// registered entry → that entry; allowlisted shared-deployment chain →
/// default; otherwise throws `UnsupportedNetworkError`.
///
/// The returned addresses are deterministic CREATE3 *predictions*. Membership
/// in the supported set means the address is derivable on that chain, not that
/// the contracts are live there. A caller that needs a live deployment must
/// confirm on-chain (`getCode`) before use.
export function getShrincsAddresses(chainId?: number): ShrincsNetworkAddresses {
  if (chainId === undefined) return NETWORK_ADDRESSES.default;
  if (chainId in NETWORK_ADDRESSES) return NETWORK_ADDRESSES[chainId];
  if (SHRINCS_SUPPORTED_CHAIN_IDS.has(chainId)) return NETWORK_ADDRESSES.default;
  throw new UnsupportedNetworkError(chainId);
}
