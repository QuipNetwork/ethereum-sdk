// Copyright (C) 2025 quip.network
//
// SPDX-License-Identifier: AGPL-3.0-or-later

import { getAddress } from "viem";

import { keccak256, toHex } from "viem";

import { computeCreate3Address } from "../../addresses.js";
import {
  CANONICAL_OPERATOR,
  LIVE_SALT_PREIMAGES,
  permissionlessAddress,
  senderGuardedAddress,
  senderGuardedRawSalt,
} from "../../internal/createxSalts.js";
import { NETWORK_ADDRESSES as V1_NETWORK_ADDRESSES } from "../../addresses.js";
import {
  CANONICAL_ENTRYPOINT_V07,
  NETWORK_ADDRESSES,
  V1_IDENTITY_DOMAIN,
  getShrincsAddresses,
  getShrincsWalletAddress,
  v1Commitment,
} from "../addresses.js";
import { UnsupportedNetworkError } from "../errors.js";

// The published registry — `DEPLOYMENTS.md`, `src/v1/shrincs/addresses.ts`, and
// `src/v1/addresses.json`. These are the addresses the SDK tells integrators to
// use, so they are pinned here as independent literals and then RE-DERIVED from
// (CreateX, CANONICAL_OPERATOR, salt preimage) below. Comparing the SDK's
// literals against literals would only detect edits to this file; re-deriving is
// what catches a changed salt string, a changed operator, or drift in the guard
// formula — the failures that put contracts at unpublished addresses.
const PUBLISHED = {
  WalletFactory: "0xA2B2F71456a799FCf4EF7A3111c4B96b3e928cc8",
  ShrincsWalletImplementation: "0xF1d46c0D63d4b9E818000A08B8814256Ff6A7683",
  ShrincsPaymaster: "0x430c8c89492E3541e141148Dd7a7D6dD432e5890",
  ShrincsPaymasterImpl: "0x770032699296b77c1D5f6599aC5883D56864AA09",
  ShrincsVerifier: "0x650fE657d289F354352243100ae5d5c3cAe214B7",
} as const;

// The `-beta.3` generation Base mainnet and Ethereum run until the V5 verifier
// pair and the `-beta.4` implementations are deployed there.
const PUBLISHED_BETA3 = {
  ShrincsWalletImplementation: "0xc4E4652898bB12C4f0Ba9083829689B1963135E7",
  ShrincsPaymaster: "0x430c8c89492E3541e141148Dd7a7D6dD432e5890",
  ShrincsPaymasterImpl: "0xAd31002F1a0ea4A1DbBA827b1eF0f15e9FF86Ca4",
  ShrincsVerifier: "0xF2f9E6D692da41b089c3c261c41509669eEc5567",
} as const;

// Every derived row: published address ← the preimage it must derive from. The
// verifier is deliberately absent — it is hashsigs-solidity's own CREATE3 deploy
// on an unguarded salt, not ours to derive.
const DERIVED_ROWS = [
  ["WalletFactory", PUBLISHED.WalletFactory, LIVE_SALT_PREIMAGES.WalletFactoryProxy],
  [
    "ShrincsWalletImplementation",
    PUBLISHED.ShrincsWalletImplementation,
    LIVE_SALT_PREIMAGES.ShrincsWalletImplementation,
  ],
  ["ShrincsPaymaster", PUBLISHED.ShrincsPaymaster, LIVE_SALT_PREIMAGES.ShrincsPaymasterProxy],
  [
    "ShrincsPaymasterImpl",
    PUBLISHED.ShrincsPaymasterImpl,
    LIVE_SALT_PREIMAGES.ShrincsPaymasterImpl,
  ],
] as const;

describe("shrincs addresses", () => {
  it("exposes the canonical deterministic Shrincs addresses on the default entry", () => {
    const d = NETWORK_ADDRESSES.default;
    expect(d.EntryPoint).toBe(CANONICAL_ENTRYPOINT_V07);
    expect(d.ShrincsWalletImplementation).toBe(PUBLISHED.ShrincsWalletImplementation);
    expect(d.ShrincsPaymaster).toBe(PUBLISHED.ShrincsPaymaster);
    expect(d.ShrincsPaymasterImpl).toBe(PUBLISHED.ShrincsPaymasterImpl);
    expect(d.ShrincsVerifier).toBe(PUBLISHED.ShrincsVerifier);
  });

  it("addresses are valid checksummed addresses", () => {
    for (const a of Object.values(PUBLISHED)) {
      expect(getAddress(a)).toBe(a); // throws if the checksum is wrong
    }
  });

  it("getShrincsAddresses returns the default entry for chains on the current generation", () => {
    // The Shrincs contracts share one CREATE3-deterministic address set, so a
    // chain without an entry of its own resolves to `default`.
    expect(getShrincsAddresses(84532)).toEqual(NETWORK_ADDRESSES.default); // Base Sepolia
    expect(getShrincsAddresses(11155420)).toEqual(NETWORK_ADDRESSES.default); // OP Sepolia
    expect(getShrincsAddresses(777)).toEqual(NETWORK_ADDRESSES.default); // MIDL testnet
    expect(getShrincsAddresses()).toEqual(NETWORK_ADDRESSES.default);
  });

  it("Base mainnet and Ethereum stay on the beta.3 generation until beta.4 lands there", () => {
    // The V5 verifier pair is not deployed on either mainnet, so creating a
    // wallet there against the default (beta.4) implementation would fail.
    for (const chainId of [1, 8453]) {
      const a = getShrincsAddresses(chainId);
      expect(a.EntryPoint).toBe(CANONICAL_ENTRYPOINT_V07);
      expect(a.ShrincsWalletImplementation).toBe(PUBLISHED_BETA3.ShrincsWalletImplementation);
      expect(a.ShrincsPaymaster).toBe(PUBLISHED_BETA3.ShrincsPaymaster);
      expect(a.ShrincsPaymasterImpl).toBe(PUBLISHED_BETA3.ShrincsPaymasterImpl);
      expect(a.ShrincsVerifier).toBe(PUBLISHED_BETA3.ShrincsVerifier);
    }
  });

  it("getShrincsAddresses throws UnsupportedNetworkError for unknown chain ids", () => {
    expect(() => getShrincsAddresses(999999)).toThrow(UnsupportedNetworkError);
  });

  it("getShrincsAddresses returns the default entry for the live testnets", () => {
    // Live V1.0.1 deployments as of 2026-08-27: Base Sepolia and OP Sepolia.
    expect(getShrincsAddresses(84532)).toEqual(NETWORK_ADDRESSES.default);
    expect(getShrincsAddresses(11155420)).toEqual(NETWORK_ADDRESSES.default);
  });

  it("getShrincsAddresses returns the default entry when chainId is omitted", () => {
    expect(getShrincsAddresses()).toEqual(NETWORK_ADDRESSES.default);
  });
});

describe("published registry re-derived from the canonical operator", () => {
  it.each(DERIVED_ROWS)(
    "%s derives from its salt preimage",
    (_name, published, preimage) => {
      expect(senderGuardedAddress(CANONICAL_OPERATOR, preimage)).toBe(published);
    },
  );

  it("the v1 registry's WalletFactory agrees with the derivation", () => {
    // Sourced from `src/v1/addresses.json` (written by `scripts/release.ts`).
    // The WalletFactory row is the live sender-guarded proxy; the remaining keys
    // in that file are sunset WOTS+-era rows with a different derivation.
    expect(getAddress(V1_NETWORK_ADDRESSES.default.WalletFactory)).toBe(
      senderGuardedAddress(CANONICAL_OPERATOR, LIVE_SALT_PREIMAGES.WalletFactoryProxy),
    );
  });

  it("keeps the squat surface closed: permissioned never equals permissionless", () => {
    for (const preimage of Object.values(LIVE_SALT_PREIMAGES)) {
      expect(senderGuardedAddress(CANONICAL_OPERATOR, preimage)).not.toBe(
        permissionlessAddress(CANONICAL_OPERATOR, preimage),
      );
    }
  });

  it("every canonical address is distinct", () => {
    const derived = Object.values(LIVE_SALT_PREIMAGES).map((p) =>
      senderGuardedAddress(CANONICAL_OPERATOR, p),
    );
    expect(new Set(derived).size).toBe(derived.length);
  });

  describe("raw salt layout", () => {
    it.each(Object.entries(LIVE_SALT_PREIMAGES))("%s", (_name, preimage) => {
      const body = senderGuardedRawSalt(CANONICAL_OPERATOR, preimage).slice(2);
      expect(body).toHaveLength(64);
      // bytes 0-19: the operator → CreateX takes the permissioned branch
      expect(body.slice(0, 40)).toBe(CANONICAL_OPERATOR.slice(2).toLowerCase());
      // byte 20: cross-chain flag OFF → the same address on every chain
      expect(body.slice(40, 42)).toBe("00");
    });
  });
});

describe("V1 identity codec (byte-exact with Solidity)", () => {
  // Fixed fixture shared with the Solidity golden test
  // (test/ShrincsWallet/behaviors/identity.t.sol).
  const statefulC = `0x${"11".repeat(32)}` as const;
  const statelessC = `0x${"22".repeat(32)}` as const;
  const owner = "0x00000000000000000000000000000000000000AA" as const;

  // The 32-byte commitment for the fixture, pinned. BOTH sides must return this
  // exact value — it proves the domain and ABI encoding agree.
  const GOLDEN =
    "0xd165e4bbba9307d943f384fcaeaeb3c123bd87cfb9124a19d0a14fd4a3ae57df";

  it("V1 identity domain matches Solidity", () => {
    expect(V1_IDENTITY_DOMAIN).toBe(
      keccak256(toHex("QUIP_SHRINCS_IDENTITY_V1"))
    );
  });

  it("v1Commitment matches the cross-language golden", () => {
    expect(v1Commitment(statefulC, statelessC, owner)).toBe(GOLDEN);
  });

  it("v1Commitment is a full 32-byte digest", () => {
    const id = v1Commitment(statefulC, statelessC, owner);
    expect((id.length - 2) / 2).toBe(32);
  });

  it("v1Commitment binds each input", () => {
    const base = v1Commitment(statefulC, statelessC, owner);
    expect(v1Commitment(`0x${"33".repeat(32)}`, statelessC, owner)).not.toBe(
      base
    );
    expect(v1Commitment(statefulC, `0x${"44".repeat(32)}`, owner)).not.toBe(
      base
    );
    expect(
      v1Commitment(
        statefulC,
        statelessC,
        "0x00000000000000000000000000000000000000bb"
      )
    ).not.toBe(base);
  });
});

describe("SHRINCS V1 address predictor", () => {
  const FACTORY = "0xE567d318819c067c26fC1E44D04beD2b4FE93BCC" as const;
  const statefulC = keccak256(toHex("stateful"));
  const statelessC = keccak256(toHex("stateless"));
  const owner = "0x00000000000000000000000000000000000000AA" as const;

  it("getShrincsWalletAddress equals computeCreate3Address(factory, v1Commitment)", () => {
    expect(getShrincsWalletAddress(FACTORY, statefulC, statelessC, owner)).toBe(
      computeCreate3Address(FACTORY, v1Commitment(statefulC, statelessC, owner))
    );
  });

  it("getShrincsWalletAddress is deterministic for the same identity", () => {
    const addr = getShrincsWalletAddress(FACTORY, statefulC, statelessC, owner);
    expect(getShrincsWalletAddress(FACTORY, statefulC, statelessC, owner)).toBe(
      addr
    );
  });

  it("getShrincsWalletAddress binds statefulC, statelessC, and owner", () => {
    const addr = getShrincsWalletAddress(FACTORY, statefulC, statelessC, owner);
    expect(
      getShrincsWalletAddress(
        FACTORY,
        keccak256(toHex("attacker-key")),
        statelessC,
        owner
      )
    ).not.toBe(addr);
    expect(
      getShrincsWalletAddress(
        FACTORY,
        statefulC,
        keccak256(toHex("other-stateless")),
        owner
      )
    ).not.toBe(addr);
    expect(
      getShrincsWalletAddress(
        FACTORY,
        statefulC,
        statelessC,
        "0x00000000000000000000000000000000000000bb"
      )
    ).not.toBe(addr);
  });
});
