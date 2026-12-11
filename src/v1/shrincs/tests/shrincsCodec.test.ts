// Copyright (C) 2025 quip.network
//
// SPDX-License-Identifier: AGPL-3.0-or-later

import { readFileSync } from "node:fs";

import {
  type Address,
  type Hex,
  concat,
  decodeAbiParameters,
  keccak256,
  size,
  sliceHex,
  toBytes,
  toHex,
} from "viem";

import {
  ERC1271_ECDSA_BYTES,
  ERC1271_MAGIC,
  ERC1271_SIGNATURE_BYTES,
  ERC1271_VERSION,
  HASH_SUITE_KECCAK_256,
  SHRINCS_PROFILE_ID,
  STATELESS_PAYLOAD_BYTES,
  STATELESS_PK_BYTES,
  STATELESS_PQ_BYTES,
} from "../constants.js";
import { StatelessEncodingLengthError } from "../errors.js";
import * as Codec from "../shrincsCodec.js";
import { ShrincsSigner, type ShrincsKeyPair } from "../shrincsSigner.js";
import type { ShrincsPublicKey, StatelessSignature } from "../types.js";

const WALLET = "0x5B38Da6a701c568545dCfcB03FcB875f56beddC4" as Address;
const CHAIN_ID = 31337;
const EMPTY_DATA_HASH = keccak256("0x");
const MAX_SIG = 8;
// hashsigs-wasm enforces >= 32-byte seeds (ERR_SEED_TOO_SHORT) — hash the label to 32 bytes.
const seed = (s: string) => keccak256(toHex(new TextEncoder().encode(s)));

let mainKey: ShrincsKeyPair;
let erc1271Key: ShrincsKeyPair;

beforeAll(async () => {
  const signer = await ShrincsSigner.create(new TextEncoder().encode("codec-test (hd seed padding)"));
  mainKey = signer.keygenFromSeedHex(seed("shrincs codec main key seed"), {
    maxSignatures: MAX_SIG,
  });
  erc1271Key = signer.keygenFromSeedHex(seed("shrincs codec erc1271 key seed"), {
    maxSignatures: MAX_SIG,
  });
});

describe("shrincsCodec transferOwnership acceptance", () => {
  const NEW_OWNER = "0x00000000000000000000000000000000000000c3" as Address;

  it("statefulMaxSignatures reads the budget the keygen declared", () => {
    expect(Codec.statefulMaxSignatures(mainKey.publicKey.statefulPublicKey)).toBe(MAX_SIG);
    const bytes = toBytes(mainKey.publicKey.statefulPublicKey);
    bytes[64] = 0x01; // 0x01000008 big-endian
    expect(Codec.statefulMaxSignatures(toHex(bytes))).toBe(0x01000000 + MAX_SIG);
    expect(() => Codec.statefulMaxSignatures("0x1234")).toThrow(/68 bytes/);
  });

  it("buildOwnershipAcceptanceContext mirrors _verifyOwnershipAcceptance's context", () => {
    const ds = Codec.domainSeparator(CHAIN_ID, WALLET);
    const ctx = Codec.buildOwnershipAcceptanceContext({
      domainSeparator: ds,
      newOwner: NEW_OWNER,
      nextCommitment: erc1271Key.publicKeyCommitment,
    });
    expect(ctx).toEqual({
      domainSeparator: ds,
      nonce: ("0x" + "00".repeat(32)) as Hex,
      keyVersion: ("0x" + "00".repeat(32)) as Hex,
      actionType: Codec.ACTION_TRANSFER_OWNERSHIP,
      payloadHash: Codec.transferOwnershipPayloadHash(NEW_OWNER, erc1271Key.publicKeyCommitment),
    });
    // Same payload hash the current owner's binding signature carries — the two
    // messages differ only by the commitment each is bound to.
    expect(ctx.payloadHash).toBe(
      keccak256(concat([`0x${"00".repeat(12)}${NEW_OWNER.slice(2)}`, erc1271Key.publicKeyCommitment]))
    );
  });

  it("signOwnershipAcceptance verifies against the signing bundle's own commitment only", () => {
    const ds = Codec.domainSeparator(CHAIN_ID, WALLET);
    // `erc1271Key` plays the incoming bundle here (any fresh keypair would).
    const incoming = erc1271Key;
    const sig = incoming.signOwnershipAcceptance(ds, NEW_OWNER);
    expect(sig.authPath.length).toBe(1);

    const messageFor = (commitment: Hex, owner: Address) =>
      Codec.statefulRawMessageHash(
        commitment,
        Codec.statefulActionMessageHash(
          commitment,
          Codec.buildOwnershipAcceptanceContext({ domainSeparator: ds, newOwner: owner, nextCommitment: commitment })
        )
      );
    const message = messageFor(incoming.publicKeyCommitment, NEW_OWNER);
    expect(incoming.verifyStatefulEnvelope(incoming.publicKey, message, sig)).toBe(true);
    // A verifier holding only the public bundle reaches the same verdict.
    expect(mainKey.verifyStatefulEnvelope(incoming.publicKey, message, sig)).toBe(true);
    // Not an acceptance for another owner, and not one by another bundle.
    expect(
      incoming.verifyStatefulEnvelope(incoming.publicKey, messageFor(incoming.publicKeyCommitment, WALLET), sig)
    ).toBe(false);
    expect(
      mainKey.verifyStatefulEnvelope(mainKey.publicKey, messageFor(mainKey.publicKeyCommitment, NEW_OWNER), sig)
    ).toBe(false);
    // Explicit leaf.
    expect(incoming.signOwnershipAcceptance(ds, NEW_OWNER, 3).authPath.length).toBe(3);
  });
});

describe("shrincsCodec", () => {
  it("publicKeyCommitment matches the wasm keygen's own commitment (preimage parity)", () => {
    // The TS keccak preimage ("shrincs-public-key" ‖ statefulPublicKey ‖ pkSeed
    // ‖ hypertreeRoot) must reproduce exactly what the Rust keygen computed.
    for (const key of [mainKey, erc1271Key]) {
      expect(
        Codec.publicKeyCommitment({
          statefulPublicKey: key.publicKey.statefulPublicKey,
          pkSeed: key.publicKey.pkSeed,
          hypertreeRoot: key.publicKey.hypertreeRoot,
        })
      ).toBe(key.publicKeyCommitment);
    }
  });

  it("buildStatefulRotationTarget derives the on-chain next commitment", () => {
    // `rotateKey` grafts a FRESH stateful subkey onto the CURRENT bundle's
    // stateless root. This test needs some second stateful public key to play
    // the "fresh subkey" role; rather than paying for a third SPHINCS keygen,
    // it borrows the stateful half of the erc1271 keypair generated in
    // `beforeAll`.
    const target = Codec.buildStatefulRotationTarget({
      nextStatefulPublicKey: erc1271Key.publicKey.statefulPublicKey,
      currentPkSeed: mainKey.publicKey.pkSeed,
      currentHypertreeRoot: mainKey.publicKey.hypertreeRoot,
    });
    expect(target.statefulPublicKey).toBe(erc1271Key.publicKey.statefulPublicKey);
    expect(target.publicKeyCommitment).toBe(
      Codec.publicKeyCommitment({
        statefulPublicKey: erc1271Key.publicKey.statefulPublicKey,
        pkSeed: mainKey.publicKey.pkSeed,
        hypertreeRoot: mainKey.publicKey.hypertreeRoot,
      })
    );
    // Grafting changed the stateful half, so the commitment must move.
    expect(target.publicKeyCommitment).not.toBe(mainKey.publicKeyCommitment);
  });

  it("statefulTreeId hashes pkSeed ‖ root and ignores the trailing maxSignatures", () => {
    const spk = mainKey.publicKey.statefulPublicKey;
    expect(toBytes(spk).length).toBe(68);
    expect(Codec.statefulTreeId(spk)).toBe(keccak256(sliceHex(spk, 0, 64)));
    // Re-declaring the budget changes the commitment, not the tree.
    const bytes = toBytes(spk);
    bytes[67] = (bytes[67] + 1) & 0xff;
    const rebudgeted = toHex(bytes);
    expect(rebudgeted).not.toBe(spk);
    expect(Codec.statefulTreeId(rebudgeted)).toBe(Codec.statefulTreeId(spk));
    // Distinct trees differ.
    expect(Codec.statefulTreeId(erc1271Key.publicKey.statefulPublicKey)).not.toBe(
      Codec.statefulTreeId(spk)
    );
    expect(() => Codec.statefulTreeId(sliceHex(spk, 0, 67))).toThrow(/68 bytes/);
  });

  it("statelessTreeId hashes pkSeed ‖ hypertreeRoot", () => {
    const { pkSeed, hypertreeRoot } = mainKey.publicKey;
    expect(Codec.statelessTreeId(pkSeed, hypertreeRoot)).toBe(
      keccak256(concat([sliceHex(pkSeed, 0, 32), sliceHex(hypertreeRoot, 0, 32)]))
    );
    expect(
      Codec.statelessTreeId(erc1271Key.publicKey.pkSeed, erc1271Key.publicKey.hypertreeRoot)
    ).not.toBe(Codec.statelessTreeId(pkSeed, hypertreeRoot));
    expect(() => Codec.statelessTreeId(sliceHex(pkSeed, 0, 31), hypertreeRoot)).toThrow(
      /32 bytes/
    );
    expect(() =>
      Codec.statelessTreeId(concat([pkSeed, "0x00"]), hypertreeRoot)
    ).toThrow(/32 bytes/);
  });

  // Same constants are asserted in
  // test/ShrincsWallet/behaviors/_statefulTreeId.t.sol and
  // test/ShrincsWallet/behaviors/_statelessTreeId.t.sol.
  it("tree ids match the Foundry cross-language vectors", () => {
    const sequential68 =
      "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243" as Hex;
    expect(Codec.statefulTreeId(sequential68)).toBe(
      "0x002030bde3d4cf89919649775cd71875c4d0ab1708a380e03fefc3a28aa24831"
    );
    expect(
      Codec.statelessTreeId(
        ("0x" + "11".repeat(32)) as Hex,
        ("0x" + "22".repeat(32)) as Hex
      )
    ).toBe(
      "0x3e92e0db88d6afea9edc4eedf62fffa4d92bcdfc310dccbe943747fe8302e871"
    );
  });

  it("domain separator binds tag, chainId, and address", () => {
    const base = Codec.domainSeparator(CHAIN_ID, WALLET);
    expect(base).toMatch(/^0x[0-9a-f]{64}$/);
    expect(Codec.domainSeparator(CHAIN_ID, WALLET)).toBe(base); // deterministic
    expect(Codec.domainSeparator(CHAIN_ID + 1, WALLET)).not.toBe(base);
    expect(
      Codec.domainSeparator(CHAIN_ID, "0x000000000000000000000000000000000000dEaD")
    ).not.toBe(base);
    expect(
      Codec.domainSeparator(CHAIN_ID, WALLET, keccak256(toHex("other-tag")))
    ).not.toBe(base);
  });

  it("rotation domain separator folds a distinct per-path tag into the base", () => {
    const base = Codec.domainSeparator(CHAIN_ID, WALLET);
    const recover = Codec.rotationDomainSeparator(
      base,
      Codec.ROTATION_DOMAIN_RECOVER_WALLET
    );
    const handover = Codec.rotationDomainSeparator(
      base,
      Codec.ROTATION_DOMAIN_TRANSFER_OWNERSHIP
    );
    // Mirrors `EfficientHashLib.hash(base, tag)` on-chain.
    expect(recover).toBe(
      keccak256(concat([base, Codec.ROTATION_DOMAIN_RECOVER_WALLET]))
    );
    // The two paths must never share a rotation domain (handover→recovery downgrade).
    expect(recover).not.toBe(handover);
    expect(recover).not.toBe(base);
    expect(Codec.ROTATION_DOMAIN_RECOVER_WALLET).toBe(
      keccak256(toBytes("quip.shrincs.rotation.recoverWallet"))
    );
    expect(Codec.ROTATION_DOMAIN_TRANSFER_OWNERSHIP).toBe(
      keccak256(toBytes("quip.shrincs.rotation.transferOwnership"))
    );
  });

  it("payload hashes bind every field", () => {
    const target = "0x00000000000000000000000000000000000000b0" as Address;
    const exec = Codec.executePayloadHash(target, 0n, EMPTY_DATA_HASH, 0n);
    expect(Codec.executePayloadHash(target, 1n, EMPTY_DATA_HASH, 0n)).not.toBe(exec);
    expect(Codec.executePayloadHash(target, 0n, keccak256("0x01"), 0n)).not.toBe(exec);
    // 4th field is the signer's maxFee CEILING — bound so a relayer cannot
    // raise the cap on a signed execute.
    expect(Codec.executePayloadHash(target, 0n, EMPTY_DATA_HASH, 1n)).not.toBe(exec);

    const withdraw = Codec.withdrawPayloadHash(target, 5n);
    expect(Codec.withdrawPayloadHash(target, 6n)).not.toBe(withdraw);

    const upgrade = Codec.upgradePayloadHash(target, false, EMPTY_DATA_HASH);
    expect(Codec.upgradePayloadHash(target, true, EMPTY_DATA_HASH)).not.toBe(upgrade);

    const setKey = Codec.setErc1271KeyPayloadHash(mainKey.publicKeyCommitment);
    expect(setKey).toBe(
      Codec.setErc1271KeyPayloadHash(mainKey.publicKeyCommitment, HASH_SUITE_KECCAK_256)
    );
    expect(
      Codec.setErc1271KeyPayloadHash(erc1271Key.publicKeyCommitment)
    ).not.toBe(setKey);

    // rotateKeyPayloadHash is the single-word EfficientHashLib.hash(commitment).
    expect(Codec.rotateKeyPayloadHash(mainKey.publicKeyCommitment)).toBe(
      keccak256(mainKey.publicKeyCommitment)
    );
  });

  it("markLeavesUsed payload binds the exact target array (content, order, length)", () => {
    // leavesHash preimage is one 32-byte word per leaf index, in order — the
    // TS image of the wallet's EfficientHashLib word buffer.
    expect(Codec.leavesHash([1, 2])).toBe(
      keccak256(concat([toHex(1n, { size: 32 }), toHex(2n, { size: 32 })]))
    );
    // The payload hash is the single-word EfficientHashLib.hash(leavesHash).
    const base = Codec.markLeavesUsedPayloadHash(Codec.leavesHash([1, 2]));
    expect(base).toBe(keccak256(Codec.leavesHash([1, 2])));
    // A signed revocation authorizes exactly its array: reorder, extend, and
    // drop must all move the hash (a submitter cannot alter the batch).
    expect(Codec.markLeavesUsedPayloadHash(Codec.leavesHash([2, 1]))).not.toBe(base);
    expect(Codec.markLeavesUsedPayloadHash(Codec.leavesHash([1, 2, 3]))).not.toBe(base);
    expect(Codec.markLeavesUsedPayloadHash(Codec.leavesHash([1]))).not.toBe(base);
  });

  it("encodeInitPayload matches the wallet decodeInit head layout", () => {
    const payload = Codec.encodeInitPayload({
      mainBundle: mainKey.publicKey,
      erc1271Bundle: erc1271Key.publicKey,
    });
    // Fixed 6-word head: commitment ‖ pkSeed ‖ mainBundle offset ‖ hashSuite ‖
    // erc1271Bundle offset ‖ erc1271HashSuite (what `Codec.decodeInit` slices).
    const word = (i: number): Hex => sliceHex(payload, i * 32, (i + 1) * 32);
    expect(word(0)).toBe(mainKey.publicKeyCommitment);
    expect(word(1)).toBe(mainKey.publicKey.pkSeed);
    expect(BigInt(word(3))).toBe(BigInt(HASH_SUITE_KECCAK_256));
    expect(BigInt(word(5))).toBe(BigInt(HASH_SUITE_KECCAK_256));
    // Both embedded PublicKey tuples decode back to their bundles.
    const [, , pk, , erc1271Pk] = decodeAbiParameters(
      [
        { name: "commitment", type: "bytes32" },
        { name: "pkSeed", type: "bytes32" },
        Codec.abiTuples.publicKey,
        { name: "hashSuite", type: "uint32" },
        Codec.abiTuples.publicKey,
        { name: "erc1271HashSuite", type: "uint32" },
      ],
      payload
    );
    expect(pk).toEqual(Codec.publicKeyToAbi(mainKey.publicKey));
    expect(erc1271Pk).toEqual(Codec.publicKeyToAbi(erc1271Key.publicKey));
    expect(Codec.decodeInitPayload(payload)).toEqual({
      mainBundle: mainKey.publicKey,
      erc1271Bundle: erc1271Key.publicKey,
    });
  });

  it("encodeUpgradeData matches the wallet decodeUpgradeAuth head layout", () => {
    const signature = mainKey.signStatefulRawAt(keccak256(toHex("upgrade auth")), 2);
    const statelessSig = mainKey.signStatelessRaw(keccak256(toHex("probe")));
    const nonce = 7n;
    const probePayload = Codec.encodeProbeVector({
      bundle: mainKey.publicKey,
      statefulSig: signature,
      statelessSig,
    });
    const blob = Codec.encodeUpgradeData({
      publicKey: mainKey.publicKey,
      signature,
      shouldMigrate: true,
      migratorPayload: "0xdeadbeef",
      nonce,
      probePayload,
    });
    // Fixed 6-word head: PublicKey offset ‖ StatefulSignature offset ‖
    // shouldMigrate ‖ migratorPayload offset ‖ nonce ‖ probePayload offset.
    // head[0] == 0xc0 is exactly what the wallet's `verifyUpgrade` shape-sniff
    // reads as "full auth blob" (vs 0x60 for a bare probe vector); the nonce
    // stays at head[4] so the beta.2 5-field decoder still reads it.
    const word = (i: number): Hex => sliceHex(blob, i * 32, (i + 1) * 32);
    expect(BigInt(word(0))).toBe(0xc0n); // PublicKey offset == full-blob sniff value
    expect(BigInt(word(2))).toBe(1n); // shouldMigrate
    expect(BigInt(word(4))).toBe(nonce); // blob-borne action nonce
    // Dynamic-field offsets 0/1/3/5 point past the 6-word head (0xc0).
    expect(BigInt(word(1)) >= 0xc0n).toBe(true);
    expect(BigInt(word(3)) >= 0xc0n).toBe(true);
    expect(BigInt(word(5)) >= 0xc0n).toBe(true);
  });

  it("encodeProbeVector head[0] is 0x60 (bare vector shape-sniff value)", () => {
    const statefulSig = mainKey.signStatefulRawAt(keccak256(toHex("probe sf")), 1);
    const statelessSig = mainKey.signStatelessRaw(keccak256(toHex("probe sl")));
    const vector = Codec.encodeProbeVector({
      bundle: mainKey.publicKey,
      statefulSig,
      statelessSig,
    });
    const word0 = sliceHex(vector, 0, 32);
    expect(BigInt(word0)).toBe(0x60n); // three tail offsets → PublicKey at 0x60
    // The third field is `bytes`: the fixed-layout PQ section, not an ABI struct.
    const [, , pq] = decodeAbiParameters(
      [Codec.abiTuples.publicKey, Codec.abiTuples.statefulSignature, { type: "bytes" }],
      vector
    );
    expect(pq).toBe(Codec.encodeStatelessSignature(statelessSig));
  });

  it("encodeLegacyProbeVector carries the stateless half as an ABI struct, same 0x60 head", () => {
    const statefulSig = mainKey.signStatefulRawAt(keccak256(toHex("probe sf")), 1);
    const statelessSig = mainKey.signStatelessRaw(keccak256(toHex("probe sl")));
    const vector = Codec.encodeLegacyProbeVector({
      bundle: mainKey.publicKey,
      statefulSig,
      statelessSig,
    });
    expect(BigInt(sliceHex(vector, 0, 32))).toBe(0x60n);
    const [bundle, stateful, stateless] = decodeAbiParameters(
      [
        Codec.abiTuples.publicKey,
        Codec.abiTuples.statefulSignature,
        Codec.abiTuples.statelessSignature,
      ],
      vector
    );
    expect(bundle).toEqual(Codec.publicKeyToAbi(mainKey.publicKey));
    expect(stateful).toEqual(statefulSig);
    expect(stateless).toEqual(statelessSig);
    // Differs from the fixed-layout vector only in the stateless half.
    expect(vector).not.toBe(
      Codec.encodeProbeVector({ bundle: mainKey.publicKey, statefulSig, statelessSig })
    );
  });

  it("probeDigest mirrors the on-chain keccak256(uint256(uint160(impl)))", () => {
    const impl = "0x000000000000000000000000000000000000bEEF" as `0x${string}`;
    const expected = keccak256(
      `0x${BigInt(impl).toString(16).padStart(64, "0")}` as Hex
    );
    expect(Codec.probeDigest(impl)).toBe(expected);
  });

  it("round-trips the userOp.signature ABI blob with a live signature", () => {
    const message = keccak256(toHex("codec blob message"));
    const signature = mainKey.signStatefulRawAt(message, 3);
    expect(signature.authPath.length).toBe(3);

    // The hybrid blob carries the owner's co-signature as an opaque third field.
    const ownerEcdsaSig = `0x${"22".repeat(65)}` as Hex;
    const blob = Codec.encodeUserOpSignature(mainKey.publicKey, signature, ownerEcdsaSig);
    const decoded = Codec.decodeUserOpSignature(blob);

    expect(decoded.publicKey).toEqual(mainKey.publicKey);
    expect(decoded.signature).toEqual(signature);
    expect(decoded.ecdsaSig).toBe(ownerEcdsaSig);
    // The decoded signature still verifies against the original message.
    expect(mainKey.verifyStatefulRaw(message, decoded.signature)).toBe(true);
  });

  it("round-trips the paymaster sponsorship blob (plain pair, no co-signature)", () => {
    const message = keccak256(toHex("sponsorship blob message"));
    const signature = mainKey.signStatefulRawAt(message, 2);

    const blob = Codec.encodeSponsorshipSignature(mainKey.publicKey, signature);
    const decoded = Codec.decodeSponsorshipSignature(blob);

    expect(decoded.publicKey).toEqual(mainKey.publicKey);
    expect(decoded.signature).toEqual(signature);
    expect(mainKey.verifyStatefulRaw(message, decoded.signature)).toBe(true);
  });
});

// The stateless fixed layout is defined upstream (hashsigs-solidity 0.4.0
// `StatelessLayout`). Upstream's golden vector file is the independent oracle:
// it carries one signature both as the pre-0.4.0 ABI envelope and as the
// fixed-layout payload, so re-encoding the first must reproduce the second.
describe("shrincsCodec stateless fixed layout", () => {
  const golden = JSON.parse(
    readFileSync(
      "dependencies/@quip.network-hashsigs-solidity-0.4.0/test/test_vectors/stateless-compact-256s.json",
      "utf-8"
    )
  );
  const [goldenPk, goldenSig] = decodeAbiParameters(
    [Codec.abiTuples.publicKey, Codec.abiTuples.statelessSignature],
    golden.vectors.valid.abiEnvelope as Hex
  ) as unknown as [ShrincsPublicKey, StatelessSignature];
  const ecdsaSig = ("0x" + "ec".repeat(ERC1271_ECDSA_BYTES)) as Hex;

  it("mirrors upstream's sizes, version and profile id", () => {
    expect(STATELESS_PK_BYTES).toBe(golden.pkLength);
    expect(STATELESS_PQ_BYTES).toBe(golden.pqLength);
    expect(STATELESS_PAYLOAD_BYTES).toBe(golden.payloadLength);
    expect(ERC1271_VERSION).toBe(golden.compactEncodingVersion);
    expect(SHRINCS_PROFILE_ID).toBe(keccak256(toBytes(golden.profile)));
    expect(ERC1271_MAGIC).toBe(toHex("QPCS"));
    expect(ERC1271_SIGNATURE_BYTES).toBe(29_358);
  });

  it("re-encodes upstream's golden signature byte-for-byte", () => {
    expect(Codec.encodeStatelessPayload(goldenPk, goldenSig)).toBe(
      golden.vectors.valid.compactPayload
    );
    expect(Codec.encodeStatelessSignature(goldenSig)).toBe(
      sliceHex(golden.vectors.valid.compactPayload as Hex, STATELESS_PK_BYTES)
    );
  });

  it("encodeErc1271Signature lays out MAGIC, VERSION, PROFILE_ID, ECDSA, PK and PQ", () => {
    const envelope = Codec.encodeErc1271Signature({
      publicKey: goldenPk,
      signature: goldenSig,
      ecdsaSig,
    });
    expect(size(envelope)).toBe(ERC1271_SIGNATURE_BYTES);
    expect(sliceHex(envelope, 0, 4)).toBe(ERC1271_MAGIC);
    expect(sliceHex(envelope, 4, 5)).toBe(toHex(ERC1271_VERSION, { size: 1 }));
    expect(sliceHex(envelope, 5, 37)).toBe(SHRINCS_PROFILE_ID);
    expect(sliceHex(envelope, 37, 102)).toBe(ecdsaSig);
    expect(sliceHex(envelope, 102)).toBe(golden.vectors.valid.compactPayload);
    // The same signature in the pre-0.4.0 ABI form is over three times larger.
    expect(
      size(
        Codec.encodeLegacyErc1271Signature({
          publicKey: goldenPk,
          signature: goldenSig,
          ecdsaSig,
        })
      )
    ).toBe(91_840);
  });

  it.each([
    {
      name: "a missing hypertree layer",
      run: () =>
        Codec.encodeStatelessSignature({
          ...goldenSig,
          hypertree: goldenSig.hypertree.slice(1),
        }),
    },
    {
      name: "a mis-sized key field whose total width is unchanged",
      run: () =>
        Codec.encodeStatelessPayload(
          {
            ...goldenPk,
            pkSeed: concat([goldenPk.pkSeed, "0x00"]),
            hypertreeRoot: sliceHex(goldenPk.hypertreeRoot, 1),
          },
          goldenSig
        ),
    },
    {
      name: "a 64-byte ECDSA signature",
      run: () =>
        Codec.encodeErc1271Signature({
          publicKey: goldenPk,
          signature: goldenSig,
          ecdsaSig: sliceHex(ecdsaSig, 1),
        }),
    },
  ])("throws StatelessEncodingLengthError for $name", ({ run }) => {
    expect(run).toThrow(StatelessEncodingLengthError);
  });
});
