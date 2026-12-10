// Copyright (C) 2026 quip.network
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// FORK SMOKE, UPGRADE PATHS: every upgrade between the wallet generations the
// SDK operates, driven through `ShrincsWalletClient.upgradeToAndCall` against
// the real deployed bytecode.
//
// The upgrade TARGET decodes the `verifyUpgrade` probe, and the generations
// disagree on its stateless half: V1.0.1-beta.2 and -beta.3 take an ABI struct,
// this tree's implementation (-beta.4) takes the fixed layout. So a path only
// works if the SDK encodes the probe for the target, not for the wallet:
//
//   beta.2 -> beta.3   ABI-struct probe   (migrating)
//   beta.2 -> beta.4   fixed-layout probe (migrating)
//   beta.3 -> beta.4   fixed-layout probe
//   beta.4 -> beta.3   ABI-struct probe
//
// Each path uses its own wallet and ends with a signed `execute`, proving the
// wallet is operable on the generation it landed on.
//
// Forks Base mainnet at a block where the live factory vets beta.2 and beta.3;
// this tree's implementation is deployed and vetted on the fork. Requires
// `API_URL_BASE` (never skips), like the other fork smoke suites.
import "dotenv/config";

import { describe, it, expect, beforeAll, afterAll } from "@jest/globals";
import {
  type Address,
  type Hex,
  type PublicClient,
  type TestClient,
  type WalletClient,
  createPublicClient,
  createTestClient,
  createWalletClient,
  encodeAbiParameters,
  http,
  keccak256,
  parseEther,
} from "viem";
import { base } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { createAnvil, type Anvil } from "@viem/anvil";

import { walletFactoryAbi } from "../../abi/WalletFactory.js";
import {
  SHRINCS_WALLET_BETA2_IMPLEMENTATION,
  SHRINCS_WALLET_BETA3_IMPLEMENTATION,
  SHRINCS_WALLET_BETA4_IMPLEMENTATION,
  getShrincsWalletAddress,
  v1Commitment,
} from "../addresses.js";
import { HASH_SUITE_KECCAK_256 } from "../constants.js";
import { abiTuples, encodeInitPayload, publicKeyToAbi } from "../shrincsCodec.js";
import { ShrincsFactoryClient } from "../shrincsFactoryClient.js";
import { type ShrincsSigner } from "../shrincsSigner.js";
import { ShrincsWalletClient } from "../shrincsWalletClient.js";
import { type WalletVersionId } from "../versions/index.js";
import {
  deployAndVetCurrentImplementation,
  makeShrincsSigner,
} from "./utils/shrincsAnvilFixture.js";

// A Base mainnet block at which the live factory vets both beta.2 and beta.3.
const FORK_BLOCK_NUMBER = 56_482_000n;
// Live WalletFactory proxy (CreateX-deterministic; src/v1/addresses.json).
const FACTORY = "0xA2B2F71456a799FCf4EF7A3111c4B96b3e928cc8" as Address;
const FORK_PORT = 8566;
const MAX_SIGS = 8;
const SIGNER_SEED = 0x91;
const RECIPIENT = "0x000000000000000000000000000000000000dEaD" as Address;

describe("SDK fork smoke: upgrade paths between wallet generations", () => {
  const owner = privateKeyToAccount(
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
  );

  let anvil: Anvil;
  let publicClient: PublicClient;
  let walletClient: WalletClient;
  let testClient: TestClient;
  let signer: ShrincsSigner;
  // Every wallet and every migration takes fresh key material from here.
  let nextDerivationIndex = 0x100;

  const freshIndex = (): number => nextDerivationIndex++;

  /// A `ShrincsWalletClient` for `walletAddress`, signing with the main key at
  /// `derivationIndex`.
  function clientFor(walletAddress: Address, derivationIndex: number): ShrincsWalletClient {
    return new ShrincsWalletClient({
      walletAddress,
      publicClient,
      walletClient,
      signer,
      commitment: signer.recoverKeyPair(derivationIndex, { maxSignatures: MAX_SIGS })
        .publicKeyCommitment,
      derivationIndex,
      chainId: base.id,
      account: owner.address,
    });
  }

  /// Deploys a beta.2 wallet with a raw factory call: beta.2 takes the old init
  /// payload (a bare ERC-1271 commitment), which the SDK's deploy surface no
  /// longer produces.
  async function createBeta2Wallet(): Promise<ShrincsWalletClient> {
    const derivationIndex = freshIndex();
    const mainKey = signer.recoverKeyPair(derivationIndex, { maxSignatures: MAX_SIGS });
    const erc1271Commitment = signer.recoverKeyPair(freshIndex(), {
      maxSignatures: MAX_SIGS,
    }).publicKeyCommitment;
    const initPayload = encodeAbiParameters(
      [
        { name: "commitment", type: "bytes32" },
        { name: "pkSeed", type: "bytes32" },
        abiTuples.publicKey,
        { name: "hashSuite", type: "uint32" },
        { name: "erc1271Commitment", type: "bytes32" },
        { name: "erc1271HashSuite", type: "uint32" },
      ],
      [
        mainKey.publicKeyCommitment,
        mainKey.publicKey.pkSeed,
        publicKeyToAbi(mainKey.publicKey),
        HASH_SUITE_KECCAK_256,
        erc1271Commitment,
        HASH_SUITE_KECCAK_256,
      ]
    );
    // The factory indexes vetted implementations by runtime codehash.
    const code = await publicClient.getCode({ address: SHRINCS_WALLET_BETA2_IMPLEMENTATION });
    const index = await publicClient.readContract({
      address: FACTORY,
      abi: walletFactoryAbi,
      functionName: "getVettedCodeIndex",
      args: [keccak256(code!)],
    });
    const creationFee = await publicClient.readContract({
      address: FACTORY,
      abi: walletFactoryAbi,
      functionName: "creationFee",
    });
    const hash = await walletClient.writeContract({
      chain: base,
      address: FACTORY,
      abi: walletFactoryAbi,
      functionName: "deploySpecificWalletProxy",
      args: [
        v1Commitment(mainKey.publicKeyCommitment, erc1271Commitment, owner.address),
        index,
        owner.address,
        initPayload,
      ],
      value: creationFee,
      account: owner,
    });
    await publicClient.waitForTransactionReceipt({ hash });
    const walletAddress = getShrincsWalletAddress(
      FACTORY,
      mainKey.publicKeyCommitment,
      erc1271Commitment,
      owner.address
    );
    await testClient.setBalance({ address: walletAddress, value: parseEther("1") });
    return clientFor(walletAddress, derivationIndex);
  }

  /// Deploys a wallet on `implementation` (beta.3 or later) through the SDK.
  async function createWallet(implementation: Address): Promise<ShrincsWalletClient> {
    const client = await new ShrincsFactoryClient({
      publicClient,
      walletClient,
      account: owner.address,
      chainId: base.id,
      factoryAddress: FACTORY,
      walletImplementation: implementation,
    }).createShrincsWallet({
      signer,
      maxSignatures: MAX_SIGS,
      derivationIndex: freshIndex(),
      erc1271: { derivationIndex: freshIndex(), maxSignatures: MAX_SIGS },
    });
    await testClient.setBalance({ address: client.walletAddress, value: parseEther("1") });
    return client;
  }

  /// A migrator payload installing never-used bundles, and the derivation
  /// index of its main key.
  function freshMigration(): { migratorPayload: Hex; derivationIndex: number } {
    const derivationIndex = freshIndex();
    return {
      derivationIndex,
      migratorPayload: encodeInitPayload({
        mainBundle: signer.recoverKeyPair(derivationIndex, { maxSignatures: MAX_SIGS })
          .publicKey,
        erc1271Bundle: signer.recoverKeyPair(freshIndex(), { maxSignatures: MAX_SIGS })
          .publicKey,
      }),
    };
  }

  /// The wallet is on `expected` and a signed `execute` lands on it.
  async function expectOperableOn(
    client: ShrincsWalletClient,
    expected: WalletVersionId
  ): Promise<void> {
    expect((await client.resolveVersion()).id).toBe(expected);
    const before = await client.getWalletState();
    const receipt = await client.execute({ target: RECIPIENT, value: 1n });
    expect(receipt.status).toBe("success");
    expect((await client.getWalletState()).actionNonce).toBe(before.actionNonce + 1n);
  }

  beforeAll(async () => {
    const forkUrl = process.env.API_URL_BASE;
    if (!forkUrl) {
      throw new Error("API_URL_BASE is required for the fork smoke test (set it in .env)");
    }
    anvil = createAnvil({ port: FORK_PORT, forkUrl, forkBlockNumber: FORK_BLOCK_NUMBER });
    await anvil.start();
    const transport = http(`http://127.0.0.1:${anvil.port}`);
    publicClient = createPublicClient({ chain: base, transport }) as PublicClient;
    walletClient = createWalletClient({ chain: base, transport, account: owner }) as WalletClient;
    testClient = createTestClient({ chain: base, mode: "anvil", transport }) as TestClient;
    await testClient.setBalance({ address: owner.address, value: parseEther("100") });
    signer = await makeShrincsSigner(SIGNER_SEED);

    // This tree's implementation, through CreateX at its pinned -beta.4 address.
    expect(
      await deployAndVetCurrentImplementation({
        publicClient,
        walletClient,
        testClient,
        chain: base,
        factory: FACTORY,
      })
    ).toBe(SHRINCS_WALLET_BETA4_IMPLEMENTATION);
  }, 180_000);

  afterAll(async () => {
    await anvil?.stop();
  });

  it("beta.2 -> beta.3: migrating upgrade, ABI-struct probe", async () => {
    const wallet = await createBeta2Wallet();
    expect((await wallet.resolveVersion()).id).toBe("v1.0.1-beta.2");
    const { migratorPayload, derivationIndex } = freshMigration();

    await wallet.upgradeToAndCall({
      newImplementation: SHRINCS_WALLET_BETA3_IMPLEMENTATION,
      shouldMigrate: true,
      migratorPayload,
    });

    await expectOperableOn(clientFor(wallet.walletAddress, derivationIndex), "v1.0.1-beta.3");
  }, 240_000);

  it("beta.2 -> beta.4: migrating upgrade, fixed-layout probe", async () => {
    const wallet = await createBeta2Wallet();
    const { migratorPayload, derivationIndex } = freshMigration();

    await wallet.upgradeToAndCall({
      newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
      shouldMigrate: true,
      migratorPayload,
    });

    await expectOperableOn(clientFor(wallet.walletAddress, derivationIndex), "latest");
  }, 240_000);

  it("beta.3 -> beta.4: fixed-layout probe", async () => {
    const wallet = await createWallet(SHRINCS_WALLET_BETA3_IMPLEMENTATION);
    expect((await wallet.resolveVersion()).id).toBe("v1.0.1-beta.3");

    await wallet.upgradeToAndCall({ newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION });

    await expectOperableOn(wallet, "latest");
  }, 240_000);

  it("beta.4 -> beta.3: ABI-struct probe", async () => {
    const wallet = await createWallet(SHRINCS_WALLET_BETA4_IMPLEMENTATION);
    expect((await wallet.resolveVersion()).id).toBe("latest");

    await wallet.upgradeToAndCall({ newImplementation: SHRINCS_WALLET_BETA3_IMPLEMENTATION });

    await expectOperableOn(wallet, "v1.0.1-beta.3");
  }, 240_000);
});
