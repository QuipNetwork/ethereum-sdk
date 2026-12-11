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
// Wallet version resolution: every generation is recognized from its pinned
// implementation address and mapped to its own ABI + signature encoding. The
// resolver is strict: an implementation that is neither pinned nor declared by
// the caller is rejected, never assumed to be the latest generation.
import { describe, it, expect } from "@jest/globals";
import { getAddress, type Address } from "viem";

import {
  SHRINCS_WALLET_BETA2_IMPLEMENTATION,
  SHRINCS_WALLET_BETA3_IMPLEMENTATION,
  SHRINCS_WALLET_BETA4_IMPLEMENTATION,
} from "../addresses.js";
import { UnknownWalletVersionError } from "../errors.js";
import {
  KNOWN_WALLET_VERSIONS,
  LATEST_WALLET_VERSION,
  resolveWalletVersion,
  shrincsWalletBeta2Abi,
  v1_0_1_beta2,
  v1_0_1_beta3,
} from "../versions/index.js";

const RANDOM_IMPL = "0x00000000000000000000000000000000DeaDBeef" as Address;

describe("wallet version resolution", () => {
  it("recognizes the beta.2 implementation as the frozen beta.2 generation", () => {
    const v = resolveWalletVersion(SHRINCS_WALLET_BETA2_IMPLEMENTATION);
    expect(v.id).toBe("v1.0.1-beta.2");
    expect(v).toBe(v1_0_1_beta2);
    expect(v.abi).toBe(shrincsWalletBeta2Abi);
  });

  it("recognizes beta.2 regardless of address checksum casing", () => {
    const lower = SHRINCS_WALLET_BETA2_IMPLEMENTATION.toLowerCase() as Address;
    expect(resolveWalletVersion(lower).id).toBe("v1.0.1-beta.2");
  });

  it("maps each pinned implementation to its stateless signature encoding", () => {
    const encodingOf = (impl: Address) =>
      resolveWalletVersion(impl).quirks.statelessSignatureEncoding;
    expect(encodingOf(SHRINCS_WALLET_BETA2_IMPLEMENTATION)).toBe("abiStruct");
    expect(encodingOf(SHRINCS_WALLET_BETA3_IMPLEMENTATION)).toBe("abiStruct");
    expect(encodingOf(SHRINCS_WALLET_BETA4_IMPLEMENTATION)).toBe("fixedLayout");
  });

  it("recognizes the beta.3 and beta.4 implementations", () => {
    expect(resolveWalletVersion(SHRINCS_WALLET_BETA3_IMPLEMENTATION)).toBe(v1_0_1_beta3);
    expect(resolveWalletVersion(SHRINCS_WALLET_BETA4_IMPLEMENTATION)).toBe(
      LATEST_WALLET_VERSION
    );
  });

  it("rejects an unrecognized implementation instead of assuming latest", () => {
    let thrown: unknown;
    try {
      resolveWalletVersion(RANDOM_IMPL);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(UnknownWalletVersionError);
    expect((thrown as UnknownWalletVersionError).implementation).toBe(getAddress(RANDOM_IMPL));
  });

  it("resolves an unpinned implementation only through an explicit declaration", () => {
    const declared = [{ implementation: RANDOM_IMPL, version: v1_0_1_beta3 }];
    expect(resolveWalletVersion(RANDOM_IMPL, declared)).toBe(v1_0_1_beta3);
    expect(() => resolveWalletVersion(RANDOM_IMPL, [])).toThrow(UnknownWalletVersionError);
  });

  it("a declaration cannot override a pinned implementation", () => {
    const declared = [
      { implementation: SHRINCS_WALLET_BETA3_IMPLEMENTATION, version: LATEST_WALLET_VERSION },
    ];
    expect(resolveWalletVersion(SHRINCS_WALLET_BETA3_IMPLEMENTATION, declared)).toBe(
      v1_0_1_beta3
    );
  });

  it("beta.2 quirks describe the deployed surface", () => {
    expect(v1_0_1_beta2.quirks).toEqual({
      erc1271CommitmentGetter: "getErc1271Commitment",
      erc1271KeyArgument: "bytes32Commitment",
      hasStatefulLeafBitmapWord: false,
      enforcesSpentTreeFreshnessOnMigrate: false,
      handoverAcceptance: "none",
      statelessSignatureEncoding: "abiStruct",
    });
    // The working-tree generation runs against the hashsigs 0.4.0 verifier.
    expect(LATEST_WALLET_VERSION.quirks.statelessSignatureEncoding).toBe("fixedLayout");
  });

  it("beta.2 ABI is the frozen deployed surface, not the current one", () => {
    const fnNames = new Set(
      (shrincsWalletBeta2Abi as ReadonlyArray<{ type: string; name?: string }>)
        .filter((e) => e.type === "function")
        .map((e) => e.name)
    );
    // Renamed getter + audit-fix additions distinguish the generations.
    expect(fnNames.has("getErc1271Commitment")).toBe(true);
    expect(fnNames.has("getErc1271PublicKeyCommitment")).toBe(false);
    expect(fnNames.has("statefulLeafBitmapWord")).toBe(false);
  });

  it("every generation is address-resolvable and no address is claimed twice", () => {
    const all = KNOWN_WALLET_VERSIONS.flatMap((v) => v.implementations.map(getAddress));
    expect(KNOWN_WALLET_VERSIONS.every((v) => v.implementations.length > 0)).toBe(true);
    expect(new Set(all).size).toBe(all.length);
    expect(KNOWN_WALLET_VERSIONS).toContain(LATEST_WALLET_VERSION);
  });
});
