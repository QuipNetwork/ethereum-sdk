// Copyright (C) 2025 quip.network
//
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  decodeAbiParameters,
  encodeAbiParameters,
  getAddress,
  size,
  type Address,
  type Hex,
  type LocalAccount,
  type PublicClient,
  type TransactionReceipt,
  type WalletClient,
  keccak256,
  toHex,
  toBytes,
} from "viem";

import { privateKeyToAccount } from "viem/accounts";

import { HASH_SUITE_KECCAK_256, STATELESS_PQ_BYTES } from "../constants.js";
import * as Codec from "../shrincsCodec.js";
import {
  AuthLeafInTargetsError,
  GasEstimationError,
  InvalidKeyAcceptanceError,
  InvalidOwnerAcceptanceError,
  OwnerMismatchError,
  ShrincsHdDerivationError,
  ZeroAddressOwnerError,
  StatefulTreeSpentError,
  StatelessTreeSpentError,
  UnknownWalletVersionError,
  UnsupportedByWalletVersionError,
} from "../errors.js";
import {
  SHRINCS_WALLET_BETA2_IMPLEMENTATION,
  SHRINCS_WALLET_BETA3_IMPLEMENTATION,
  SHRINCS_WALLET_BETA4_IMPLEMENTATION,
} from "../addresses.js";
import { encodeInitPayload } from "../shrincsCodec.js";
import { ShrincsSigner, type ShrincsKeyPair } from "../shrincsSigner.js";
import {
  ShrincsWalletClient,
  signOwnershipAcceptance,
  type OwnershipAcceptance,
} from "../shrincsWalletClient.js";
import {
  LATEST_WALLET_VERSION,
  v1_0_1_beta3,
  type DeclaredWalletImplementation,
} from "../versions/index.js";
import { type StatelessSignature } from "../types.js";
import { type PackedUserOperation } from "../../userOpCodec.js";

const WALLET = "0x5B38Da6a701c568545dCfcB03FcB875f56beddC4" as Address;
const ACCOUNT = "0x00000000000000000000000000000000000000a1" as Address;
const CHAIN_ID = 31337;
const SIGNING_BUDGET = 8;
const MAX_SIG = SIGNING_BUDGET;
const EXECUTE_FEE = 10_000_000n;
const TX_HASH =
  "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const;
const ZERO32 = ("0x" + "00".repeat(32)) as Hex;
const ZERO_ADDRESS =
  "0x0000000000000000000000000000000000000000" as Address;
const WRONG_OWNER = "0x00000000000000000000000000000000000000b2" as Address;
const ENTRY_POINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032" as Address;
const seed = (s: string) => keccak256(toHex(new TextEncoder().encode(s)));

let keypair: ShrincsKeyPair;
let freshKey: ShrincsKeyPair;
/// Second never-installed bundle, so a migrate payload can carry a fresh main
/// AND a fresh, distinct ERC-1271 bundle.
let freshErc1271Key: ShrincsKeyPair;
let signer: ShrincsSigner;

const slotWord = (implementation: Address): Hex =>
  `0x${implementation.slice(2).toLowerCase().padStart(64, "0")}` as Hex;

// The pinned beta.4 implementation as an ERC-1967 slot word, so the version
// resolver reads these mock wallets as the `latest` generation (whose ABI
// matches the current-getter names `walletRead` returns).
const LATEST_IMPL_SLOT = slotWord(SHRINCS_WALLET_BETA4_IMPLEMENTATION);
// An implementation this SDK build does not pin.
const UNPINNED_IMPL = "0x00000000000000000000000000000000c0DE1A7e" as Address;

beforeAll(async () => {
  signer = await ShrincsSigner.create(new TextEncoder().encode("any master (hd seed padding)"));
  keypair = signer.keygenFromSeedHex(seed("shrincs wallet main key seed"), {
    maxSignatures: MAX_SIG,
  });
  freshKey = signer.keygenFromSeedHex(seed("shrincs wallet fresh key seed"), {
    maxSignatures: MAX_SIG,
  });
  freshErc1271Key = signer.keygenFromSeedHex(seed("shrincs wallet fresh erc1271 key seed"), {
    maxSignatures: MAX_SIG,
  });
});

function walletRead(
  functionName: string,
  overrides: Record<string, unknown> = {}
): unknown {
  if (Object.prototype.hasOwnProperty.call(overrides, functionName)) {
    return overrides[functionName];
  }
  switch (functionName) {
    case "owner":
      return ACCOUNT;
    case "version":
      return 1n;
    case "getExecuteFee":
      return EXECUTE_FEE;
    case "getShrincsPublicKeyCommitment":
      return keypair.publicKeyCommitment;
    case "getErc1271PublicKeyCommitment":
      return ZERO32;
    case "getHashSuite":
      return HASH_SUITE_KECCAK_256;
    case "getErc1271HashSuite":
      return HASH_SUITE_KECCAK_256;
    case "keyVersion":
      return 0n;
    case "actionNonce":
      return 0n;
    case "maxSignatures":
      return MAX_SIG;
    case "statefulLeavesUsed":
      return 0;
    case "remainingStatefulSignatures":
      return SIGNING_BUDGET;
    case "isStatefulLeafUsed":
      return false;
    case "statefulLeafBitmapWord":
      return 0n;
    case "verifyUpgrade":
      return undefined; // view probe: resolves (no revert) in these mocks
    default:
      throw new Error(`unexpected wallet read: ${functionName}`);
  }
}

describe("ShrincsWalletClient fee-free writes", () => {
  function makeFeeFreeWriteClient(): {
    client: ShrincsWalletClient;
    capturedValue: () => bigint | undefined;
  } {
    let writeValue: bigint | undefined;
    const publicClient = {
      getChainId: async () => CHAIN_ID,
      getCode: async () => "0x6000" as Hex,
      getStorageAt: async () => LATEST_IMPL_SLOT,
      multicall: async ({
        contracts,
      }: {
        contracts: readonly { functionName: string }[];
      }) =>
        contracts.map((c) => ({
          status: "success" as const,
          result: walletRead(c.functionName),
        })),
      readContract: async ({ functionName }: { functionName: string }) =>
        walletRead(functionName),
      waitForTransactionReceipt: async () =>
        ({
          status: "success",
          transactionHash: TX_HASH,
        }) as unknown as TransactionReceipt,
    } as unknown as PublicClient;
    const walletClient = {
      getAddresses: async () => [ACCOUNT],
      writeContract: async (params: { value?: bigint }) => {
        writeValue = params.value;
        return TX_HASH;
      },
    } as unknown as WalletClient;
    const client = new ShrincsWalletClient({
      walletAddress: WALLET,
      publicClient,
      walletClient,
      // A signer is required to build the verifyUpgrade probe vector.
      signer,
      keypair,
      commitment: seed("vault"),
      chainId: CHAIN_ID,
      account: ACCOUNT,
    });
    return { client, capturedValue: () => writeValue };
  }

  const feeFreeOpts = { gas: 100_000n, skipPreflightChecks: true } as const;

  it("markLeavesUsed submits with value 0n even when executeFee is non-zero", async () => {
    const { client, capturedValue } = makeFeeFreeWriteClient();

    await client.markLeavesUsed({ leaves: [2] }, feeFreeOpts);

    expect(capturedValue()).toBe(0n);
    expect(capturedValue()).not.toBe(EXECUTE_FEE);
  });

  it("withdrawDepositTo submits with value 0n even when executeFee is non-zero", async () => {
    const { client, capturedValue } = makeFeeFreeWriteClient();

    await client.withdrawDepositTo({ to: ACCOUNT, amount: 1n }, feeFreeOpts);

    expect(capturedValue()).toBe(0n);
    expect(capturedValue()).not.toBe(EXECUTE_FEE);
  });

  it("upgradeToAndCall submits with value 0n even when executeFee is non-zero", async () => {
    const { client, capturedValue } = makeFeeFreeWriteClient();
    await client.upgradeToAndCall(
      { newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION },
      feeFreeOpts
    );

    expect(capturedValue()).toBe(0n);
    expect(capturedValue()).not.toBe(EXECUTE_FEE);
  });
});

function makeWalletClient(
  overrides: Record<string, unknown> = {},
  declaredImplementations: readonly DeclaredWalletImplementation[] = []
): ShrincsWalletClient {
  const publicClient = {
    getChainId: async () => CHAIN_ID,
    getCode: async () => "0x6000" as Hex,
    getStorageAt: async () => LATEST_IMPL_SLOT,
    multicall: async ({
      contracts,
    }: {
      contracts: readonly { functionName: string }[];
    }) =>
      contracts.map((c) => ({
        status: "success" as const,
        result: walletRead(c.functionName, overrides),
      })),
    readContract: async ({ functionName }: { functionName: string }) =>
      walletRead(functionName, overrides),
  } as unknown as PublicClient;
  const walletClient = {
    getAddresses: async () => [ACCOUNT],
  } as unknown as WalletClient;
  return new ShrincsWalletClient({
    walletAddress: WALLET,
    publicClient,
    walletClient,
    signer,
    keypair,
    commitment: seed("vault"),
    chainId: CHAIN_ID,
    account: ACCOUNT,
    declaredImplementations,
  });
}

function localAccount(address: Address): LocalAccount {
  return { address } as LocalAccount;
}

// The upgrade TARGET decodes the probe vector, so its stateless half follows the
// target's generation, whatever generation the wallet itself is on (these mock
// wallets are all on the latest one).
describe("ShrincsWalletClient upgrade probe encoding", () => {
  const FIXED_LAYOUT = [
    Codec.abiTuples.publicKey,
    Codec.abiTuples.statefulSignature,
    { type: "bytes" },
  ] as const;
  const ABI_STRUCT = [
    Codec.abiTuples.publicKey,
    Codec.abiTuples.statefulSignature,
    Codec.abiTuples.statelessSignature,
  ] as const;

  it("encodes the fixed layout for a beta.4 target", () => {
    const vector = makeWalletClient().buildUpgradeProbeVector(
      SHRINCS_WALLET_BETA4_IMPLEMENTATION
    );
    const decoded = decodeAbiParameters(FIXED_LAYOUT, vector);
    expect(size(decoded[2])).toBe(STATELESS_PQ_BYTES);
    expect(encodeAbiParameters(FIXED_LAYOUT, decoded)).toBe(vector);
  });

  it.each([
    ["beta.2", SHRINCS_WALLET_BETA2_IMPLEMENTATION],
    ["beta.3", SHRINCS_WALLET_BETA3_IMPLEMENTATION],
  ])("encodes the ABI struct for a %s target", (_label, target) => {
    const vector = makeWalletClient().buildUpgradeProbeVector(target);
    const decoded = decodeAbiParameters(ABI_STRUCT, vector);
    expect(encodeAbiParameters(ABI_STRUCT, decoded)).toBe(vector);
    // The same signature in the fixed layout is what a beta.4 target takes.
    expect(
      size(Codec.encodeStatelessSignature(decoded[2] as StatelessSignature))
    ).toBe(
      STATELESS_PQ_BYTES
    );
  });

  it("encodes for the declared generation of a target the SDK does not pin", () => {
    const vector = makeWalletClient({}, [
      { implementation: UNPINNED_IMPL, version: v1_0_1_beta3 },
    ]).buildUpgradeProbeVector(UNPINNED_IMPL);
    const decoded = decodeAbiParameters(ABI_STRUCT, vector);
    expect(encodeAbiParameters(ABI_STRUCT, decoded)).toBe(vector);
  });

  it("refuses a target that is neither pinned nor declared", () => {
    expect(() => makeWalletClient().buildUpgradeProbeVector(UNPINNED_IMPL)).toThrow(
      UnknownWalletVersionError
    );
  });

  it("upgradeToAndCall refuses such a target before reading the wallet", async () => {
    const client = makeWalletClient({
      // Any wallet read would throw: the refusal must come first.
      get actionNonce(): never {
        throw new Error("wallet state was read");
      },
    });
    await expect(
      client.upgradeToAndCall({ newImplementation: UNPINNED_IMPL })
    ).rejects.toThrow(UnknownWalletVersionError);
  });
});

describe("ShrincsWalletClient upgrade preflight", () => {
  it("checks the probe against the target before reading the wallet or reserving a leaf", async () => {
    const client = makeWalletClient({
      get verifyUpgrade(): never {
        throw new Error("target rejected the probe");
      },
      // Any wallet read would throw: the probe check must come first.
      get actionNonce(): never {
        throw new Error("wallet state was read");
      },
    });
    await expect(
      client.upgradeToAndCall({ newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION })
    ).rejects.toThrow("target rejected the probe");
  });

  it("sends the bare probe vector first, then the full upgrade blob", async () => {
    const seen: Hex[] = [];
    const publicClient = {
      getChainId: async () => CHAIN_ID,
      getCode: async () => "0x6000" as Hex,
      getStorageAt: async () => LATEST_IMPL_SLOT,
      multicall: async ({ contracts }: { contracts: readonly { functionName: string }[] }) =>
        contracts.map((c) => ({ status: "success" as const, result: walletRead(c.functionName) })),
      readContract: async ({
        functionName,
        args,
      }: {
        functionName: string;
        args?: readonly unknown[];
      }) => {
        if (functionName === "verifyUpgrade") seen.push(args![1] as Hex);
        return walletRead(functionName);
      },
      waitForTransactionReceipt: async () =>
        ({ status: "success", transactionHash: TX_HASH }) as unknown as TransactionReceipt,
    } as unknown as PublicClient;
    const walletClient = {
      getAddresses: async () => [ACCOUNT],
      writeContract: async () => TX_HASH,
    } as unknown as WalletClient;
    const client = new ShrincsWalletClient({
      walletAddress: WALLET,
      publicClient,
      walletClient,
      signer,
      keypair,
      commitment: seed("vault"),
      chainId: CHAIN_ID,
      account: ACCOUNT,
    });

    await client.upgradeToAndCall(
      { newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION },
      { gas: 1n }
    );

    // Head word 0x60 is the bare vector, 0xc0 the full blob that wraps it.
    expect(seen.map((data) => BigInt(data.slice(0, 66)))).toEqual([0x60n, 0xc0n]);
    expect(seen[1]).toContain(seen[0].slice(2));
  });

  it("skips both checks with preflight: false", async () => {
    const client = makeWalletClient({
      get verifyUpgrade(): never {
        throw new Error("preflight ran");
      },
      // Stops the upgrade at the wallet state read, which only a skipped
      // preflight reaches.
      get actionNonce(): never {
        throw new Error("unreadable");
      },
    });
    await expect(
      client.upgradeToAndCall({
        newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
        preflight: false,
      })
    ).rejects.toThrow(/Failed to read actionNonce/);
  });
});

describe("ShrincsWalletClient version gating", () => {
  // A client whose wallet resolves to the frozen V1.0.1-beta.2 generation
  // (getStorageAt returns the beta.2 implementation in the ERC-1967 slot).
  function makeBeta2Client(): ShrincsWalletClient {
    const beta2Slot =
      `0x${SHRINCS_WALLET_BETA2_IMPLEMENTATION.slice(2).toLowerCase().padStart(64, "0")}` as Hex;
    const publicClient = {
      getChainId: async () => CHAIN_ID,
      getCode: async () => "0x6000" as Hex,
      getStorageAt: async () => beta2Slot,
    } as unknown as PublicClient;
    const walletClient = {
      getAddresses: async () => [ACCOUNT],
    } as unknown as WalletClient;
    return new ShrincsWalletClient({
      walletAddress: WALLET,
      publicClient,
      walletClient,
      signer,
      keypair,
      commitment: seed("vault"),
      chainId: CHAIN_ID,
      account: ACCOUNT,
    });
  }

  it("resolveVersion recognizes a beta.2 wallet", async () => {
    const version = await makeBeta2Client().resolveVersion();
    expect(version.id).toBe("v1.0.1-beta.2");
  });

  it("setErc1271Key throws UnsupportedByWalletVersionError on a beta.2 wallet", async () => {
    const client = makeBeta2Client();
    const err = await client
      .setErc1271Key({ newErc1271Key: keypair.publicKey })
      .then(
        () => {
          throw new Error("expected UnsupportedByWalletVersionError");
        },
        (e: unknown) => e
      );
    expect(err).toBeInstanceOf(UnsupportedByWalletVersionError);
    expect((err as UnsupportedByWalletVersionError).operation).toBe(
      "setErc1271Key"
    );
    expect((err as UnsupportedByWalletVersionError).versionLabel).toBe(
      "V1.0.1-beta.2"
    );
  });
});

describe("ShrincsWalletClient owner mismatch", () => {
  it("signErc1271 throws OwnerMismatchError when the owner is non-zero but wrong", async () => {
    const client = makeWalletClient({
      getErc1271PublicKeyCommitment: keypair.publicKeyCommitment,
    });
    const err = await client
      .signErc1271({
        hash: ZERO32,
        erc1271KeyPair: keypair,
        owner: localAccount(WRONG_OWNER),
      })
      .then(
        () => {
          throw new Error("expected OwnerMismatchError");
        },
        (e: unknown) => e
      );
    expect(err).toBeInstanceOf(OwnerMismatchError);
    expect((err as OwnerMismatchError).expected).toBe(ACCOUNT);
    expect((err as OwnerMismatchError).actual).toBe(WRONG_OWNER);
  });

  it("signErc1271 throws ZeroAddressOwnerError when the owner address is zero", async () => {
    const client = makeWalletClient({
      getErc1271PublicKeyCommitment: keypair.publicKeyCommitment,
    });
    await expect(
      client.signErc1271({
        hash: ZERO32,
        erc1271KeyPair: keypair,
        owner: localAccount(ZERO_ADDRESS),
      })
    ).rejects.toThrow(ZeroAddressOwnerError);
  });

  it("signExecuteUserOp throws OwnerMismatchError when the owner is non-zero but wrong", async () => {
    const client = makeWalletClient();
    await expect(
      client.signExecuteUserOp({
        userOp: {} as PackedUserOperation,
        entryPoint: ENTRY_POINT,
        owner: localAccount(WRONG_OWNER),
      })
    ).rejects.toThrow(OwnerMismatchError);
  });
});

describe("ShrincsWalletClient derivationIndex", () => {
  it("throws ShrincsHdDerivationError when derivationIndex is -1", () => {
    expect(
      () =>
        new ShrincsWalletClient({
          walletAddress: WALLET,
          publicClient: {} as PublicClient,
          walletClient: {} as WalletClient,
          keypair,
          commitment: seed("vault"),
          derivationIndex: -1,
          chainId: CHAIN_ID,
          account: ACCOUNT,
        })
    ).toThrow(ShrincsHdDerivationError);
  });
});

describe("ShrincsWalletClient spent-tree pre-flights", () => {
  const NEW_OWNER = "0x00000000000000000000000000000000000000c3" as Address;

  /// The installed stateful key with its trailing `maxSignatures` re-declared:
  /// a different commitment, the same tree.
  function rebudgeted(statefulPublicKey: Hex): Hex {
    const bytes = toBytes(statefulPublicKey);
    bytes[67] = (bytes[67] + 1) & 0xff;
    return toHex(bytes);
  }

  /// Fresh stateful subkey grafted onto the INSTALLED stateless half.
  const carriedStateless = () => ({
    ...freshKey.publicKey,
    pkSeed: keypair.publicKey.pkSeed,
    hypertreeRoot: keypair.publicKey.hypertreeRoot,
  });

  /// Runs `fn` and asserts it did NOT fail the spent-tree pre-flight (it is
  /// expected to fail later, at the unmocked send layer).
  async function passesPreflight(fn: () => Promise<unknown>): Promise<void> {
    let caught: unknown;
    try {
      await fn();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeDefined();
    expect(caught).toBeInstanceOf(GasEstimationError);
    expect(caught).not.toBeInstanceOf(StatefulTreeSpentError);
    expect(caught).not.toBeInstanceOf(StatelessTreeSpentError);
  }

  it("rotateKey refuses the installed stateful tree", async () => {
    const client = makeWalletClient();
    await expect(
      client.rotateKey({ nextStatefulPublicKey: keypair.publicKey.statefulPublicKey })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("rotateKey refuses the installed tree under a re-declared budget", async () => {
    const client = makeWalletClient();
    await expect(
      client.rotateKey({ nextStatefulPublicKey: rebudgeted(keypair.publicKey.statefulPublicKey) })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("rotateKey lets a fresh stateful tree through", async () => {
    const client = makeWalletClient();
    await passesPreflight(() =>
      client.rotateKey({ nextStatefulPublicKey: freshKey.publicKey.statefulPublicKey })
    );
  });

  /**
   * Shared assert for the rejection-reserves-no-leaf family: `call` must be
   * rejected by the spent-tree pre-flight, and leaf 1 must still be
   * unreserved afterwards. markLeavesUsed's own guard forbids authorizing
   * from inside the target set: if leaf 1 had been reserved by the rejected
   * call, the auto-pick would move to 2 and this would no longer be the
   * in-set collision it asserts.
   */
  const expectRejectionReservesNoLeaf = async (
    client: ShrincsWalletClient,
    call: () => Promise<unknown>
  ) => {
    await expect(call()).rejects.toThrow(StatefulTreeSpentError);
    await expect(client.markLeavesUsed({ leaves: [1] }, { leaf: 1 })).rejects.toThrow(
      AuthLeafInTargetsError
    );
  };

  it("rotateKey rejection reserves no leaf (the next call still picks leaf 1)", async () => {
    const client = makeWalletClient();
    await expectRejectionReservesNoLeaf(client, () =>
      client.rotateKey({ nextStatefulPublicKey: keypair.publicKey.statefulPublicKey })
    );
  });

  it("recoverWallet refuses the installed bundle", async () => {
    const client = makeWalletClient();
    await expect(client.recoverWallet({ nextKey: keypair.publicKey })).rejects.toThrow(
      StatefulTreeSpentError
    );
  });

  it("recoverWallet refuses a carried-forward stateless tree", async () => {
    const client = makeWalletClient();
    await expect(client.recoverWallet({ nextKey: carriedStateless() })).rejects.toThrow(
      StatelessTreeSpentError
    );
  });

  it("recoverWallet lets a fresh bundle through", async () => {
    const client = makeWalletClient();
    await passesPreflight(() => client.recoverWallet({ nextKey: freshKey.publicKey }));
  });

  it("transferOwnership refuses the installed bundle", async () => {
    const client = makeWalletClient();
    await expect(
      client.transferOwnership({ nextKey: keypair.publicKey, newOwner: NEW_OWNER })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("transferOwnership refuses a carried-forward stateless tree", async () => {
    const client = makeWalletClient();
    await expect(
      client.transferOwnership({ nextKey: carriedStateless(), newOwner: NEW_OWNER })
    ).rejects.toThrow(StatelessTreeSpentError);
  });

  it("transferOwnership lets a fresh, accepted bundle through", async () => {
    const client = makeWalletClient();
    const recipient = privateKeyToAccount(seed("preflight recipient"));
    const acceptance = await signOwnershipAcceptance({
      chainId: CHAIN_ID,
      walletAddress: WALLET,
      nextKeyPair: freshKey,
      newOwner: recipient,
    });
    let caught: unknown;
    try {
      await client.transferOwnership(acceptance);
    } catch (e) {
      caught = e;
    }
    expect(caught).not.toBeInstanceOf(StatefulTreeSpentError);
    expect(caught).not.toBeInstanceOf(StatelessTreeSpentError);
    expect(caught).not.toBeInstanceOf(InvalidOwnerAcceptanceError);
    expect(caught).not.toBeInstanceOf(InvalidKeyAcceptanceError);
  });

  it("setErc1271Key refuses a bundle sharing the installed main stateful tree", async () => {
    const client = makeWalletClient();
    await expect(
      client.setErc1271Key({
        newErc1271Key: {
          ...freshKey.publicKey,
          statefulPublicKey: keypair.publicKey.statefulPublicKey,
        },
      })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("setErc1271Key refuses a bundle carrying the installed main stateless root", async () => {
    const client = makeWalletClient();
    await expect(
      client.setErc1271Key({ newErc1271Key: carriedStateless() })
    ).rejects.toThrow(StatelessTreeSpentError);
  });

  it("setErc1271Key refuses re-installing the installed 1271 bundle", async () => {
    const client = makeWalletClient({
      getErc1271PublicKeyCommitment: freshKey.publicKeyCommitment,
    });
    await expect(
      client.setErc1271Key({ newErc1271Key: freshKey.publicKey })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("setErc1271Key lets a fresh bundle through", async () => {
    const client = makeWalletClient();
    await passesPreflight(() =>
      client.setErc1271Key({ newErc1271Key: freshKey.publicKey })
    );
  });

  it("upgradeToAndCall migrate refuses a 1271 bundle sharing a tree with the payload's main bundle", async () => {
    const client = makeWalletClient();
    await expect(
      client.upgradeToAndCall({
        newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
        shouldMigrate: true,
        migratorPayload: encodeInitPayload({
          mainBundle: freshKey.publicKey,
          erc1271Bundle: freshKey.publicKey,
        }),
      })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("upgradeToAndCall migrate refuses re-installing the installed 1271 bundle", async () => {
    const client = makeWalletClient({
      getErc1271PublicKeyCommitment: freshKey.publicKeyCommitment,
    });
    await expect(
      client.upgradeToAndCall({
        newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
        shouldMigrate: true,
        migratorPayload: encodeInitPayload({
          mainBundle: freshErc1271Key.publicKey,
          erc1271Bundle: freshKey.publicKey,
        }),
      })
    ).rejects.toThrow(StatefulTreeSpentError);
  });

  it("transferOwnership rejection reserves no leaf (the next call still picks leaf 1)", async () => {
    const client = makeWalletClient();
    await expectRejectionReservesNoLeaf(client, () =>
      client.transferOwnership({ nextKey: keypair.publicKey, newOwner: NEW_OWNER })
    );
  });

  it("upgradeToAndCall migrate refuses the installed bundle before reserving a leaf", async () => {
    const client = makeWalletClient();
    const migratorPayload = encodeInitPayload({
      mainBundle: keypair.publicKey,
      erc1271Bundle: freshKey.publicKey,
    });
    await expectRejectionReservesNoLeaf(client, () =>
      client.upgradeToAndCall({
        newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
        shouldMigrate: true,
        migratorPayload,
      })
    );
  });

  it("upgradeToAndCall migrate lets a fresh-bundle payload through the pre-flight", async () => {
    const client = makeWalletClient();
    await passesPreflight(() =>
      client.upgradeToAndCall({
        newImplementation: SHRINCS_WALLET_BETA4_IMPLEMENTATION,
        shouldMigrate: true,
        migratorPayload: encodeInitPayload({
          mainBundle: freshKey.publicKey,
          erc1271Bundle: freshErc1271Key.publicKey,
        }),
      })
    );
  });
});

describe("ShrincsWalletClient prepareExecute signs once", () => {
  interface CapturedCall {
    functionName: string;
    args: readonly unknown[];
    value?: bigint;
  }

  /// A keypair whose `signStatefulActionAt` is counted and delegated unchanged.
  function countingKeypair(): {
    keypair: ShrincsKeyPair;
    signs: () => number;
    leaves: () => number[];
  } {
    let signs = 0;
    const leaves: number[] = [];
    const spy = Object.create(keypair) as ShrincsKeyPair;
    spy.signStatefulActionAt = (ctx, leaf) => {
      signs += 1;
      leaves.push(leaf);
      return keypair.signStatefulActionAt(ctx, leaf);
    };
    return { keypair: spy, signs: () => signs, leaves: () => leaves };
  }

  function makePrepareClient() {
    const counted = countingKeypair();
    const estimated: CapturedCall[] = [];
    const written: CapturedCall[] = [];
    const publicClient = {
      getChainId: async () => CHAIN_ID,
      getCode: async () => "0x6000" as Hex,
      getStorageAt: async () => LATEST_IMPL_SLOT,
      multicall: async ({
        contracts,
      }: {
        contracts: readonly { functionName: string }[];
      }) =>
        contracts.map((c) => ({
          status: "success" as const,
          result: walletRead(c.functionName),
        })),
      readContract: async ({ functionName }: { functionName: string }) =>
        walletRead(functionName),
      estimateContractGas: async (call: CapturedCall) => {
        estimated.push(call);
        return 250_000n;
      },
      waitForTransactionReceipt: async () =>
        ({
          status: "success",
          transactionHash: TX_HASH,
        }) as unknown as TransactionReceipt,
    } as unknown as PublicClient;
    const walletClient = {
      getAddresses: async () => [ACCOUNT],
      writeContract: async (call: CapturedCall) => {
        written.push(call);
        return TX_HASH;
      },
    } as unknown as WalletClient;
    const client = new ShrincsWalletClient({
      walletAddress: WALLET,
      publicClient,
      walletClient,
      keypair: counted.keypair,
      commitment: seed("vault"),
      chainId: CHAIN_ID,
      account: ACCOUNT,
    });
    return { client, estimated, written, ...counted };
  }

  // Pinned fee => no fee RPCs; no `gas` => the estimate really simulates.
  const opts = { skipPreflightChecks: true, maxFeePerGas: 1n } as const;
  const transfer = { target: WRONG_OWNER, value: 1n } as const;

  it("signs exactly once across prepare + send, and sends the estimated bytes", async () => {
    const { client, estimated, written, signs, leaves } = makePrepareClient();

    const prepared = await client.prepareExecute(transfer, opts);
    expect(signs()).toBe(1);
    expect(prepared.leaf).toBe(leaves()[0]);
    // Lowest free leaf: under V1 nothing is reserved ahead of execute leaves.
    expect(prepared.leaf).toBe(1);
    expect(estimated).toHaveLength(1);
    expect(written).toHaveLength(0);

    await prepared.send();
    // `send()` re-simulates for gas but never re-signs.
    expect(signs()).toBe(1);
    expect(written).toHaveLength(1);
    expect(written[0]!.functionName).toBe("execute");
    expect(written[0]!.args).toEqual(estimated[0]!.args);
    expect(written[0]!.value).toBe(estimated[0]!.value);
  });

  it("refuses a second send without signing again", async () => {
    const { client, written, signs } = makePrepareClient();

    const prepared = await client.prepareExecute(transfer, opts);
    await prepared.send();
    await expect(prepared.send()).rejects.toThrow("already sent");

    expect(signs()).toBe(1);
    expect(written).toHaveLength(1);
  });

  it("hands every prepare and execute on one client a distinct leaf", async () => {
    const { client, signs, leaves } = makePrepareClient();

    const first = await client.prepareExecute(transfer, opts);
    const second = await client.prepareExecute(
      { ...transfer, value: 2n },
      opts
    );
    // A plain execute after two un-sent prepares must not reuse either leaf,
    // even though the on-chain bitmap (mocked) still reports both as free.
    await client.execute({ ...transfer, value: 3n }, { ...opts, gas: 100_000n });

    expect(signs()).toBe(3);
    const used = leaves();
    expect(used[0]).toBe(first.leaf);
    expect(used[1]).toBe(second.leaf);
    // Sequential from leaf 1: no deploy reservation under V1, and the in-memory
    // store keeps un-sent prepares from being reused.
    expect(used).toEqual([1, 2, 3]);
  });
});

describe("ShrincsWalletClient transferOwnership acceptance", () => {
  const RECIPIENT = privateKeyToAccount(seed("handover recipient"));
  const STRANGER = privateKeyToAccount(seed("handover stranger"));
  const sendOpts = { gas: 100_000n, skipPreflightChecks: true } as const;

  /// A write-capable client that records the args handed to `writeContract`.
  function makeCapturingClient(
    overrides: Record<string, unknown> = {},
    slot: Hex = LATEST_IMPL_SLOT,
    declaredImplementations?: readonly DeclaredWalletImplementation[]
  ): {
    client: ShrincsWalletClient;
    captured: () => { functionName: string; args: readonly unknown[]; abi: readonly unknown[] } | undefined;
  } {
    let call: { functionName: string; args: readonly unknown[]; abi: readonly unknown[] } | undefined;
    const publicClient = {
      getChainId: async () => CHAIN_ID,
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === WALLET.toLowerCase() ? ("0x6000" as Hex) : ("0x" as Hex),
      getStorageAt: async () => slot,
      multicall: async ({ contracts }: { contracts: readonly { functionName: string }[] }) =>
        contracts.map((c) => ({ status: "success" as const, result: walletRead(c.functionName, overrides) })),
      readContract: async ({ functionName }: { functionName: string }) => walletRead(functionName, overrides),
      waitForTransactionReceipt: async () =>
        ({ status: "success", transactionHash: TX_HASH }) as unknown as TransactionReceipt,
    } as unknown as PublicClient;
    const walletClient = {
      getAddresses: async () => [ACCOUNT],
      writeContract: async (params: { functionName: string; args: readonly unknown[]; abi: readonly unknown[] }) => {
        call = { functionName: params.functionName, args: params.args, abi: params.abi };
        return TX_HASH;
      },
    } as unknown as WalletClient;
    const client = new ShrincsWalletClient({
      walletAddress: WALLET,
      publicClient,
      walletClient,
      signer,
      keypair,
      commitment: seed("vault"),
      chainId: CHAIN_ID,
      account: ACCOUNT,
      declaredImplementations,
    });
    return { client, captured: () => call };
  }

  async function accepted(newOwner = RECIPIENT, nextKeyPair: ShrincsKeyPair = freshKey): Promise<OwnershipAcceptance> {
    return signOwnershipAcceptance({ chainId: CHAIN_ID, walletAddress: WALLET, nextKeyPair, newOwner });
  }

  it("signOwnershipAcceptance produces both halves bound to (newOwner, bundle)", async () => {
    const acceptance = await accepted();
    expect(acceptance.newOwner).toBe(RECIPIENT.address);
    expect(acceptance.nextKey).toEqual(freshKey.publicKey);
    expect(acceptance.keyAcceptance.authPath.length).toBe(1);
    expect(acceptance.ownerAcceptance).toMatch(/^0x[0-9a-f]{130}$/i);
    // The classical half is the wallet's QuipSignedHash typed-data signature
    // over the handover payload hash — what a browser wallet would sign.
    const { recoverTypedDataAddress } = await import("viem");
    const payloadHash = Codec.transferOwnershipPayloadHash(RECIPIENT.address, freshKey.publicKeyCommitment);
    const { quipSignedHashTypedData } = await import("../shrincsWalletClient.js");
    expect(
      await recoverTypedDataAddress({
        ...quipSignedHashTypedData(payloadHash, CHAIN_ID, WALLET),
        signature: acceptance.ownerAcceptance,
      })
    ).toBe(RECIPIENT.address);
    // Explicit leaf.
    const atLeaf3 = await signOwnershipAcceptance({
      chainId: CHAIN_ID, walletAddress: WALLET, nextKeyPair: freshKey, newOwner: RECIPIENT, leaf: 3,
    });
    expect(atLeaf3.keyAcceptance.authPath.length).toBe(3);
  });

  it("submits the seven-argument handover on a current wallet", async () => {
    const { client, captured } = makeCapturingClient();
    const acceptance = await accepted();
    await client.transferOwnership(acceptance, sendOpts);
    const call = captured();
    expect(call?.functionName).toBe("transferOwnership");
    expect(call?.args).toHaveLength(7);
    expect(call?.args[4]).toBe(RECIPIENT.address);
    expect(call?.args[5]).toEqual(acceptance.keyAcceptance);
    expect(call?.args[6]).toBe(acceptance.ownerAcceptance);
  });

  it("submits the legacy five-argument handover on a beta.2 wallet and ignores the acceptance", async () => {
    const beta2Slot =
      `0x${SHRINCS_WALLET_BETA2_IMPLEMENTATION.slice(2).toLowerCase().padStart(64, "0")}` as Hex;
    const { client, captured } = makeCapturingClient({ getErc1271Commitment: ZERO32 }, beta2Slot);
    await client.transferOwnership({ nextKey: freshKey.publicKey, newOwner: RECIPIENT.address }, sendOpts);
    const call = captured();
    expect(call?.functionName).toBe("transferOwnership");
    expect(call?.args).toHaveLength(5);
    expect(call?.args[4]).toBe(RECIPIENT.address);
    const abi = (call?.abi ?? []) as ReadonlyArray<{ type: string; name?: string; inputs?: unknown[] }>;
    const legacyEntry = abi.find(
      (e) => e.type === "function" && e.name === "transferOwnership" && (e.inputs?.length ?? 0) === 5
    );
    expect(legacyEntry).toBeDefined();
  });

  // The generation picks the stateless signature encoding and the ABI. On an
  // implementation the SDK does not pin, every path that would submit a
  // stateless signature must stop before anything is signed or sent.
  describe("on an implementation the SDK does not pin", () => {
    const unpinned = () =>
      makeCapturingClient({ getErc1271PublicKeyCommitment: keypair.publicKeyCommitment }, slotWord(UNPINNED_IMPL));

    it("resolveVersion rejects it instead of assuming the latest generation", async () => {
      const err = await unpinned().client.resolveVersion().then(
        () => undefined,
        (e: unknown) => e
      );
      expect(err).toBeInstanceOf(UnknownWalletVersionError);
      expect((err as UnknownWalletVersionError).implementation).toBe(getAddress(UNPINNED_IMPL));
    });

    it("transferOwnership refuses before submitting", async () => {
      const { client, captured } = unpinned();
      await expect(client.transferOwnership(await accepted(), sendOpts)).rejects.toThrow(
        UnknownWalletVersionError
      );
      expect(captured()).toBeUndefined();
    });

    it("recoverWallet refuses before submitting", async () => {
      const { client, captured } = unpinned();
      await expect(client.recoverWallet({ nextKey: freshKey.publicKey }, sendOpts)).rejects.toThrow(
        UnknownWalletVersionError
      );
      expect(captured()).toBeUndefined();
    });

    it("signErc1271 refuses to produce a signature", async () => {
      const { client } = unpinned();
      await expect(
        client.signErc1271({ hash: ZERO32, erc1271KeyPair: keypair, owner: localAccount(ACCOUNT) })
      ).rejects.toThrow(UnknownWalletVersionError);
    });

    it("operates it once the caller declares its generation", async () => {
      const { client, captured } = makeCapturingClient({}, slotWord(UNPINNED_IMPL), [
        { implementation: UNPINNED_IMPL, version: LATEST_WALLET_VERSION },
      ]);
      expect(await client.resolveVersion()).toBe(LATEST_WALLET_VERSION);
      await client.transferOwnership(await accepted(), sendOpts);
      expect(captured()?.args).toHaveLength(7);
    });
  });

  it("rejects a missing acceptance before spending anything", async () => {
    const { client, captured } = makeCapturingClient();
    await expect(
      client.transferOwnership({ nextKey: freshKey.publicKey, newOwner: RECIPIENT.address }, sendOpts)
    ).rejects.toThrow(InvalidOwnerAcceptanceError);
    const acceptance = await accepted();
    await expect(
      client.transferOwnership({ ...acceptance, keyAcceptance: undefined }, sendOpts)
    ).rejects.toThrow(InvalidKeyAcceptanceError);
    expect(captured()).toBeUndefined();
  });

  it("rejects the audit scenario: a mistyped newOwner nobody accepted", async () => {
    const { client, captured } = makeCapturingClient();
    const acceptance = await accepted();
    await expect(
      client.transferOwnership({ ...acceptance, newOwner: STRANGER.address }, sendOpts)
    ).rejects.toThrow(InvalidOwnerAcceptanceError);
    expect(captured()).toBeUndefined();
  });

  it("rejects an owner acceptance signed by someone other than newOwner", async () => {
    const { client } = makeCapturingClient();
    const acceptance = await accepted();
    const forged = await accepted(STRANGER);
    await expect(
      client.transferOwnership({ ...acceptance, ownerAcceptance: forged.ownerAcceptance }, sendOpts)
    ).rejects.toThrow(InvalidOwnerAcceptanceError);
  });

  it("rejects a key acceptance from a bundle other than nextKey", async () => {
    const { client } = makeCapturingClient();
    const acceptance = await accepted();
    // Signed by the INSTALLED key (bound to its own commitment) — not the incoming one.
    const byInstalled = keypair.signOwnershipAcceptance(
      Codec.domainSeparator(CHAIN_ID, WALLET),
      RECIPIENT.address
    );
    await expect(
      client.transferOwnership({ ...acceptance, keyAcceptance: byInstalled }, sendOpts)
    ).rejects.toThrow(InvalidKeyAcceptanceError);
  });

  it("rejects a key acceptance for another owner or another wallet", async () => {
    const { client } = makeCapturingClient();
    const acceptance = await accepted();
    const forStranger = await accepted(STRANGER);
    await expect(
      client.transferOwnership({ ...acceptance, keyAcceptance: forStranger.keyAcceptance }, sendOpts)
    ).rejects.toThrow(InvalidKeyAcceptanceError);
    const otherWallet = await signOwnershipAcceptance({
      chainId: CHAIN_ID,
      walletAddress: "0x00000000000000000000000000000000000000d4" as Address,
      nextKeyPair: freshKey,
      newOwner: RECIPIENT,
    });
    await expect(
      client.transferOwnership({ ...acceptance, keyAcceptance: otherWallet.keyAcceptance }, sendOpts)
    ).rejects.toThrow(InvalidKeyAcceptanceError);
  });

  it("rejects a key acceptance leaf outside the incoming key's budget", async () => {
    const { client } = makeCapturingClient();
    const acceptance = await accepted();
    const overBudget = {
      ...acceptance.keyAcceptance,
      authPath: Array.from({ length: MAX_SIG + 1 }, () => ZERO32),
    };
    await expect(
      client.transferOwnership({ ...acceptance, keyAcceptance: overBudget }, sendOpts)
    ).rejects.toThrow(/leaf 9 outside \[1, 8\]/);
  });

  it("signOwnershipAcceptance refuses the zero address", async () => {
    await expect(
      signOwnershipAcceptance({
        chainId: CHAIN_ID,
        walletAddress: WALLET,
        nextKeyPair: freshKey,
        newOwner: { address: ZERO_ADDRESS, signTypedData: async () => "0x" } as unknown as LocalAccount,
      })
    ).rejects.toThrow(ZeroAddressOwnerError);
  });
});
