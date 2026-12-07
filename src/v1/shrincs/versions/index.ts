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
//
// WALLET VERSION RESOLVER. Existing wallets on chain run a FROZEN implementation
// generation; this SDK build is compiled against the `latest` (working-tree)
// surface. To keep operating and UPGRADING older wallets, the SDK resolves a
// wallet's generation from its installed ERC-1967 implementation pointer and
// then uses that generation's ABI + quirks. Frozen generations live under
// `versions/v1_0_1_beta*/`; the current surface stays the top-level default.
//
// Resolution is STRICT. The generation decides which signature encoding and
// which ABI the SDK submits, so an implementation this build does not pin is an
// error, never a guess: `UnknownWalletVersionError` is thrown before anything
// is signed or sent. A caller operating an implementation of its own (a local
// or pre-release deployment) names its generation explicitly through
// `DeclaredWalletImplementation`.

import type { Abi, Address, Hex, PublicClient } from "viem";
import { getAddress } from "viem";

import { shrincsWalletAbi } from "../abi/ShrincsWallet.js";
import { SHRINCS_WALLET_BETA4_IMPLEMENTATION } from "../addresses.js";
import { UnknownWalletVersionError } from "../errors.js";
import type { WalletVersionDescriptor } from "./types.js";
import { v1_0_1_beta2 } from "./v1_0_1_beta2/index.js";
import { v1_0_1_beta3 } from "./v1_0_1_beta3/index.js";

export type {
  WalletVersionDescriptor,
  WalletVersionId,
  WalletVersionQuirks,
} from "./types.js";
export { v1_0_1_beta2 } from "./v1_0_1_beta2/index.js";
export { shrincsWalletBeta2Abi } from "./v1_0_1_beta2/abi.js";
export { v1_0_1_beta3 } from "./v1_0_1_beta3/index.js";
export { shrincsWalletBeta3Abi } from "./v1_0_1_beta3/abi.js";

/// The ERC-1967 implementation slot
/// (`uint256(keccak256("eip1967.proxy.implementation")) - 1`).
export const ERC1967_IMPLEMENTATION_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" as const;

/// The generation THIS SDK build was compiled against — the working-tree
/// contract (`V1.0.1-beta.4`: hashsigs-solidity 0.4.0, fixed-layout stateless
/// signatures). Matched by its pinned CREATE3 address like every other
/// generation.
export const LATEST_WALLET_VERSION: WalletVersionDescriptor = {
  id: "latest",
  label: "V1.0.1-beta.4",
  abi: shrincsWalletAbi as unknown as Abi,
  implementations: [SHRINCS_WALLET_BETA4_IMPLEMENTATION],
  quirks: {
    erc1271CommitmentGetter: "getErc1271PublicKeyCommitment",
    erc1271KeyArgument: "publicKeyBundle",
    hasStatefulLeafBitmapWord: true,
    enforcesSpentTreeFreshnessOnMigrate: true,
    handoverAcceptance: "hybrid",
    statelessSignatureEncoding: "fixedLayout",
  },
};

/// Every generation the SDK can operate, oldest first.
export const KNOWN_WALLET_VERSIONS: readonly WalletVersionDescriptor[] = [
  v1_0_1_beta2,
  v1_0_1_beta3,
  LATEST_WALLET_VERSION,
];

/// A caller's explicit statement that `implementation` is an instance of
/// `version`. For implementations this SDK build does not pin — a local anvil
/// deployment, a fork, a pre-release address. The caller takes responsibility
/// for the match: the SDK will encode signatures and calls for `version`.
/// A declaration never overrides a pinned address.
export interface DeclaredWalletImplementation {
  implementation: Address;
  version: WalletVersionDescriptor;
}

/// Resolve a generation from an installed implementation address. Strict: an
/// address that is neither pinned by this build nor in `declared` throws
/// `UnknownWalletVersionError`.
export function resolveWalletVersion(
  implementation: Address,
  declared: readonly DeclaredWalletImplementation[] = []
): WalletVersionDescriptor {
  const normalized = getAddress(implementation);
  for (const version of KNOWN_WALLET_VERSIONS) {
    if (version.implementations.some((a) => getAddress(a) === normalized)) {
      return version;
    }
  }
  for (const d of declared) {
    if (getAddress(d.implementation) === normalized) return d.version;
  }
  throw new UnknownWalletVersionError(normalized as Hex);
}

/// Read a wallet proxy's installed implementation from its ERC-1967 slot.
export async function readWalletImplementation(
  publicClient: PublicClient,
  walletAddress: Address
): Promise<Address> {
  const raw = await publicClient.getStorageAt({
    address: walletAddress,
    slot: ERC1967_IMPLEMENTATION_SLOT,
  });
  if (!raw) {
    throw new Error(
      `could not read ERC-1967 implementation slot of ${walletAddress}`
    );
  }
  // The address is the low 20 bytes of the 32-byte slot word.
  return getAddress(`0x${raw.slice(-40)}`);
}

/// Resolve a live wallet's generation by reading its installed implementation.
/// Strict, like `resolveWalletVersion`.
export async function resolveWalletVersionFromChain(
  publicClient: PublicClient,
  walletAddress: Address,
  declared: readonly DeclaredWalletImplementation[] = []
): Promise<WalletVersionDescriptor> {
  const implementation = await readWalletImplementation(
    publicClient,
    walletAddress
  );
  return resolveWalletVersion(implementation, declared);
}
