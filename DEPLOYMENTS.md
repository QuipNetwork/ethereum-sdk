# Deployments

## Live — V1.0.1 generation (BNB Chain 56 deployed 2026-12-14; Ethereum mainnet 1 deployed 2026-09-17; Base mainnet 8453 deployed 2026-08-28; Base Sepolia 84532 + OP Sepolia 11155420 deployed 2026-08-27)

### Base mainnet (8453) — deployed 2026-08-28 from commit `4588879`

Fresh chain, so the whole generation landed directly at `-beta.2` (no
upgrade path fired) at the same addresses as the testnets, after
hashsigs-solidity had deployed the V3/V4 verifier pair. `01_DeployFactory`
block 50544586 (factory impl `0x25f9cea7…c8a8`, proxy `0xf74632d4…89d0`);
`02_DeployShrincs` block 50544701 (wallet impl `0xd942124d…8da6`, paymaster
impl `0x1d4a1536…e0e7`, paymaster proxy `0x36d4ddcc…0c54`, vet
`0xd2c7feea…1815`). All three Shrincs contracts + the factory verified on
Basescan (the two impls via `forge verify-contract` after `--verify` raced
Etherscan's queue).

**Paymaster verifier key.** The proxy was initialized with the index-0
operator key (the testnets' key — a `.env` expansion slip), then rotated the
same day with owner-fiat `rotateStatefulKey` (tx `0x9823103a…019d`, block
50545015) to the **index-1 stateful subkey**; the index-0 stateless half is
carried forward (inert: the paymaster never verifies stateless signatures).
Live: commitment `0x0727577159d5862d456780f62343b8a0b02e89ac084de267ea42288b55c56857`,
epoch 1, budget 4096, 0 used. The sponsor keypair is the graft
`deriveKeyPair({ statefulIndex: 1, statelessIndex: 0, maxSignatures: 4096 })`
(see `scripts/rotate-shrincs-paymaster-key.mjs`). Epoch-0's index-0 tree is
now spent on this paymaster and stays usable on the testnets only. EntryPoint
deposit/stake not yet funded.

**Factory fees** (owner txs, ETH ≈ $2,519 at the time): `setCreationFee`
0.0004 ETH ≈ $1 (tx `0x918c40e7…8179`, block 50545018); `setExecuteFee`
0.000004 ETH ≈ $0.01 (tx `0x25d43d2c…fa2a`, block 50545029). `MAX_FEE`
immutable is 1 ETH. Testnet factories keep both at 0.

### Ethereum mainnet (1) — deployed 2026-09-17 from commit `992e8bc`

Fresh chain, so the whole V1.0.1 generation landed directly at `-beta.3`, at
the same addresses as every other chain (sender-guarded salts, operator
`0xc68B…6A26`). Ten transactions, all from the operator, all succeeded, every
contract verified on Etherscan (the wallet impl via `forge verify-contract`
after `--verify` raced the queue, as on Base):

- **Verifier pair** (hashsigs-solidity's own scripts, same canonical deployer
  key; runtime codehashes match the dep's registry): V3
  `SPHINCSPlusC256sKeccak` sibling `0x116a1387…005a` (block 25993198,
  993,736 gas, codehash `0xe8d1cd07…1954`); V4 `SHRINCS256sKeccak`
  `0xa0313a09…e70b` (block 25993205, 1,088,211 gas, codehash
  `0xe9319929…8426`).
- **`01_DeployFactory`**: factory impl `0x004e736b…aad6` (block 25993264,
  1,798,348 gas), factory proxy `0x44fb0c98…ac6c` (block 25993265, 195,640).
  `MAX_FEE` immutable 1 ETH, owner = operator.
- **`02_DeployShrincs`**, all in block 25993287: wallet impl
  `0xf73dd13d…9ec9` (4,430,149 gas), vet `0xa7d81a5d…6fa4` (101,961),
  paymaster impl `0x15530c34…6691` (2,069,797), paymaster proxy + `initialize`
  `0x67ee637f…8a81f` (275,221). No upgrade path fired.
- **Factory fees** (owner txs, mirroring Base mainnet): `setCreationFee`
  0.0004 ETH `0x815e3584…2a0d` (block 25993305); `setExecuteFee` 0.000004 ETH
  `0x53f7980f…6823` (block 25993310).

**Paymaster verifier key.** First chain under the per-chain HD-network
convention (`scripts/gen-shrincs-paymaster-verifier.mjs`,
`SHRINCS_VERIFIER_CHAIN_ID=1`, epoch 0, budget 4096): the bundle is derived
under `m/20814'/algorithm'/1'/account'/0'`. Live: commitment
`0x75de842a5faa9c8f274883a989807f0b1ba89e154f8f7a8f6e0860e9b59864bd`,
hash suite 1, epoch 0, budget 4096, 0 used. Sponsor backend config:
`ShrincsSigner.create(secret, { network: 1 })` +
`ShrincsPaymasterClient({ derivationIndex: 0 })`. EntryPoint deposit/stake
not yet funded.

Post-state: `latestWalletImpl()` `0xc4E46528…35E7`; paymaster proxy ERC-1967
slot `0xAd31002F…6Ca4`; both impls pin `SHRINCS_VERIFIER`
`0xF2f9E6D6…5567`; factory `creationFee` 4e14 / `executeFee` 4e12 wei.
Receipts under `broadcast/01_DeployFactory.s.sol/1/` and
`broadcast/02_DeployShrincs.s.sol/1/` (same `run-latest.json` hash-mislabelling
caveat as the other chains; the hashes above were checked on-chain). The
verifier receipts live in hashsigs-solidity's `broadcast/*/1/`; its
`DEPLOYMENTS.md` "Chains deployed" rows still need the Ethereum entry.

### BNB Chain (56) — deployed 2026-12-14 from commit `6d4751c`

Fresh chain, so the generation landed directly at `-beta.4`, at the same
addresses as every other chain (sender-guarded salts, operator
`0xc68B…6A26`). Six transactions, all from the operator, all succeeded. No
ShrincsPaymaster: the wallet-only path (`make deploy-shrincs-wallet-bsc`,
`DeployShrincsWallet.s.sol`) was used, so the paymaster proxy and
implementation addresses hold no code on this chain.

- **Verifier pair** (hashsigs-solidity's own scripts, same canonical deployer
  key, from hashsigs-solidity `c38205b`, same contract code as `ec6df98`): V4
  `SPHINCSPlusC256sKeccak` `0xD0bADF4a…62e4`, tx
  `0x9848d4bbac3adba505814cfe530ae8e761241ca7a18e9c8161df0f762ed5df3b`
  (block 139361236, 899,851 gas); V5 `SHRINCS256sKeccak` `0x650fE657…14B7`, tx
  `0xb10a7477d2d38032eb4cab4a2285ff77bb6491edbcbe10678c5ef4616b2d2432`
  (block 139361352, 1,110,898 gas). Runtime bytes are identical to Base
  mainnet; codehashes, `VERSION_TAG()` and `PROFILE_TAG()` match the table
  below, and the golden stateless vector verifies on chain (valid
  `0x024ad318`, tampered and wrong-message `0xffffffff`).
- **`01_DeployFactory`**, both in block 139362203: factory impl
  `0x20abef29fb8205989f605b95718732fcb9403d4e1855062c9ad0072cf518cfca`
  (1,798,348 gas), factory proxy
  `0xf199054d1088b1969c1c37d468006633a1e9e5ef7e07e12b1606a8616d613d23`
  (195,640 gas). `MAX_FEE` immutable 1 BNB, owner = operator. The factory
  impl's runtime bytes are identical to Ethereum's.
- **`DeployShrincsWallet`**, both in block 139362385: wallet impl
  `0xa07b1370d343e82b0aa718cbabfb62f702718d74b50c6124c8e94fe394fb9f8d`
  (4,322,799 gas), `vetImplementation`
  `0xd2161270af923403731f7ccb253cd3f4ea1c659d3c6b49a567a2c03e73a99b07`
  (101,949 gas). The wallet impl differs from Base and Ethereum only in the
  EIP-712 domain separator and chain id immutables (codehash
  `0x26940067…83ae`), and from a local build at `6d4751c` only inside the
  immutable windows.

Post-state, read back from the chain: factory `owner()` is the operator,
`MAX_FEE()` 1e18, `latestWalletImpl()` `0xF1d46c0D…7683`,
`getVettedCodeCount()` 1; the wallet impl reports `SHRINCS_VERIFIER()`
`0x650fE657…14B7` and `erc1271Version()` 1. The hashes above are matched to their steps by
gas used and by the events in each receipt: `run-latest.json` mislabels them,
as on earlier runs.

**Factory fees** (owner txs, BNB ≈ $441 at the time): `setCreationFee`
0.00227 BNB ≈ $1 (tx
`0xa586f2e6c3511767c3a91532a06ff7f493473ee5183a369b828b33d2da684e6f`, block
139363232); `setExecuteFee` 0.0000227 BNB ≈ $0.01 (tx
`0xb7d32830eb3034a894886194f6a5e00bfc334844b298b45fc640c0f3602dc371`, block
139363246). `MAX_FEE` immutable is 1 BNB.

Source verification: all three contracts are verified on BscScan and are full
matches on Sourcify (creation and runtime). BscScan's API rejected the factory
impl and the wallet impl with a runtime-bytecode mismatch, as Etherscan's did
on the other chains; uploading the same standard-JSON input
(`forge verify-contract --show-standard-json-input`) through BscScan's web form
succeeded.

### `-beta.4` implementations (hashsigs-solidity 0.4.0) — Base Sepolia + OP Sepolia deployed 2026-12-08; Base mainnet + Ethereum deployed 2026-12-11

The Shrincs implementations move to `V1.0.1-beta.4` for hashsigs-solidity
0.4.0: the stateless signature is the fixed `PK ‖ PQ` layout instead of an ABI
struct, and the wallet's ERC-1271 envelope shrinks to 29,358 bytes
(INVARIANTS §19). Both implementations pin the new V5 verifier. The verifier is
a constructor immutable and CREATE3 ignores constructor args, so the `-beta.3`
addresses, which already hold code pinning the V4 verifier, cannot be reused:
the generation takes new salts and new addresses. Storage is unchanged, so
**both proxies keep their addresses**; `02_DeployShrincs` deploys the two new
impls, vets the wallet impl (making it `latestWalletImpl`), and
`upgradeToAndCall`s the paymaster proxy in place (the gate in
`DeployShrincsBase` accepts `-beta.1`, `-beta.2` or `-beta.3` as the live
predecessor). Existing wallets stay on their implementation until their owner
upgrades.

**Verifier pair** (hashsigs-solidity's own CreateX scripts, canonical operator
`0xc68B…6A26`, built from hashsigs-solidity `b1e33c0` under its production
profile; same addresses on every chain):

| | `SHRINCS256sKeccak` | `SPHINCSPlusC256sKeccak` (stateless delegate) |
|---|---|---|
| Address | `0x650fE657d289F354352243100ae5d5c3cAe214B7` | `0xD0bADF4aF24f2CaF2AAf82a31c7296002CcD62e4` |
| CREATE3 salt label | `QUIP:SHRINCS256sKeccak:V5.0` | `QUIP:SPHINCSPlusC256sKeccak:V4.0` |
| Runtime codehash | `0x9c9dd934756e8a205417f75b0cda295d3da7b1a1c422dfeea598184cc9e2d48a` | `0xf85c8a48ba654fe1111a0a180f46d29918b640c7e0380898cbcc4c05560a8f70` |
| `VERSION_TAG()` | `keccak256("quip.shrincs-verifier.v5")` | `keccak256("quip.sphincsplusc-verifier.v4")` |
| `PROFILE_TAG()` | `keccak256("shrincs-256s-keccak")` | `keccak256("shrincs-256s-keccak")` |
| Base Sepolia (84532), 2026-12-07 | tx `0xc330bfbbdde3b55febc14494c5db7c751a8d88a44e92643c35bf74888bbc85f6`, block 68729377 | tx `0x063b78dcbd4af192cbcb95e310ef684ab9d1bb532769d486e11a4897ea7b348e`, block 68729119 |
| OP Sepolia (11155420), 2026-12-07 | tx `0x93a927199656a25f4e31f5bd06ef36efc795bfe2979481d32bcfac2d12b6b70a`, block 52432722 | tx `0xb92cb071c5c5b1a48571652dfe27471fcb24181ee6888d60fae56391aa5cb2d0`, block 52432688 |
| Base mainnet (8453), 2026-12-11 | tx `0x8c618a7d1b2d63d45b6b715249db7feb386a1b0e9524f062887b2074f60fe806`, block 69064604 | tx `0x3256c71043cde599a1ddfb46c5b8f2223d8645c50760e96946e0483b52a8a021`, block 69064125 |
| Ethereum (1), 2026-12-11 | tx `0xb0ab51cb084c0b3b4bf6160bb7c516585c7ffde2e2d9764db839671dde962762`, block 26607933 | tx `0x83590ab3aa31bc0c70aaaef29e1222248e49feee9869e9e911f73fc01700b610`, block 26607923 |
| BNB Chain (56), 2026-12-14 | tx `0xb10a7477d2d38032eb4cab4a2285ff77bb6491edbcbe10678c5ef4616b2d2432`, block 139361352 | tx `0x9848d4bbac3adba505814cfe530ae8e761241ca7a18e9c8161df0f762ed5df3b`, block 139361236 |

Addresses, codehashes and both tags were read back from both testnets on
2026-12-07. `script/Constants.sol` pins all of it, and
`DeployShrincsBase._requireExpectedVerifierScheme` refuses to deploy an
implementation unless the code at both addresses matches the codehash,
`VERSION_TAG()` and `PROFILE_TAG()` above. The mainnet pair was deployed on
2026-12-11 from hashsigs-solidity `ec6df98` (the merge of its `v0.4.0` tag into
`main`; same contract code as `b1e33c0`) and read back the same way: both
addresses, codehashes and tags match on Base mainnet and Ethereum.

**Implementations** (same addresses on every chain; live on the two testnets
and, since 2026-12-11, on Base mainnet and Ethereum):

| Contract | Salt preimage | Address |
|---|---|---|
| ShrincsWallet impl | `"QUIP:ShrincsWallet:Impl:V1.0.1-beta.4:" ‖ PROFILE_ID` | `0xF1d46c0D63d4b9E818000A08B8814256Ff6A7683` |
| ShrincsPaymaster impl | `"QUIP:ShrincsPaymaster:Impl:V1.0.1-beta.4:" ‖ PROFILE_ID` | `0x770032699296b77c1D5f6599aC5883D56864AA09` |

The proxies (`WalletFactory` `0xA2B2F714…8cc8`, `ShrincsPaymaster`
`0x430c8c89…5890`) and the WalletFactory impl do not move.

**Testnet deploy, 2026-12-08, from commit `b80da8e`** (`02_DeployShrincs`, all
from the operator, all succeeded):

| Step | Base Sepolia (84532) | OP Sepolia (11155420) |
|---|---|---|
| ShrincsWallet impl (4,322,799 gas) | `0xce7e4c09831abe70bb54d16ff632048684d4148a6b773ec7045bc08aafda0aa1`, block 68744683 | `0x1416a1c33e111c997ca30db153803d5d670223411103b8c7661826daa9e2c70b`, block 52434253 |
| `vetImplementation` | `0x33d360235665ed4b238de472e75ca8cf3350f0b27b4cb84e7558f8e174d6910b`, block 68744684 (199,874 gas) | `0xa0ac0dd4641ef815d627b8da560058650f11c95f9e6e80ee75c61fc732508b24`, block 52434253 (89,049 gas) |
| ShrincsPaymaster impl (2,069,797 gas) | `0xf092e694005f69dd198dcc54639467d9d3e156a0e90f4bff647864965de17dfc`, block 68744687 | `0x60d98e3765ad7b66ca816ef992b9e722e8f6d7c499e21ffecb9cdc8419fde539`, block 52434253 |
| Paymaster proxy `upgradeToAndCall` (36,192 gas) | `0x46339064251d66c9517538c4f1cbb16bf0762310f4827eaa31890e9387a47f6c`, block 68744688, from `-beta.3` | `0x5fa3d1107c7d50ac8caf91e50ff6cc050ce25e8a3e0863d8faecaf45e021115d`, block 52434253, from `-beta.2` |

Post-state, read back from both chains: `latestWalletImpl()` is
`0xF1d46c0D…7683`; the paymaster proxy's ERC-1967 slot is `0x77003269…AA09`;
both impls report `SHRINCS_VERIFIER()` `0x650fE657…14B7`; the wallet impl
reports `erc1271Version()` 1; factory and paymaster owner unchanged (operator).
Wallets that existed before the deploy stay on `-beta.2` / `-beta.3` until
their owner upgrades. The OP Sepolia hashes above are matched to their steps
by gas used: `run-latest.json` mislabels them there, as on earlier runs.

Source verification: all four implementation deployments are full matches on
Sourcify (creation and runtime). On Etherscan only the Base Sepolia paymaster
impl shows as verified; Etherscan rejects `forge verify-contract` for the other
three with a runtime-bytecode mismatch, although the same compiler input
reproduces the on-chain code locally and on Sourcify.

**Mainnet deploy, 2026-12-11, from commit `4ba3b99`.** Base mainnet and
Ethereum differ from the testnets in one way: the WalletFactory is owned by the
Safe `0x23995404D3BF1685072759DC2eAd9A193e3314F9` since 2026-11-12, so
`02_DeployShrincs` (which vets in the same run) cannot be used. The operator ran
`DeployLatestImplementations` (`make deploy-latest-impls-base`,
`make deploy-latest-impls-mainnet`), which deploys both implementations and
upgrades the paymaster proxy, and the Safe then sent `vetImplementation`. All
transactions succeeded:

| Step | Base mainnet (8453) | Ethereum (1) |
|---|---|---|
| ShrincsWallet impl (4,322,799 gas) | `0xeb44dd41c1e3a2f914b7ed3a06a0af5a6fa7b2c0301db3c8be4ffaec9746ac32`, block 69070557 | `0x632b8ccc33080f4fc041343de2877178b1cb71529085aebd64ec052237d6fa39`, block 26608015 |
| ShrincsPaymaster impl (2,069,797 gas) | `0x9a205ff5e3c2794a49c9ef2e73b8cb4592d96777dc91caae4c69de96f94226a0`, block 69070557 | `0xf26adfa9903b32d5b5e02355288145122fb38a6792a896ba3cdd71368ae2e21e`, block 26608015 |
| Paymaster proxy `upgradeToAndCall` (36,192 gas), from `-beta.3` | `0xac08b5fc38706e19f72ff607e492cb26f15ae0360612fa70872e5550e7edc211`, block 69070557 | `0xc098e1af471da1962e5a734adcb015ae5b0e4579c6cc7ec384b083d30e520c8c`, block 26608015 |
| `vetImplementation`, sent by the Safe | `0xecac5f1cf16ba33e062a7e3d92122d69e301bc09407c8937cea02af39b963e09`, block 69093003 | `0x7f1f3e6cba61ed0249b432bde4f79aaffba7396c4dba0246154f39c90492bada`, block 26608373 |

The operator's hashes above are matched to their steps by gas used:
`run-latest.json` mislabels them, as on earlier runs. The Ethereum wallet and
paymaster implementation hashes were also confirmed against Etherscan's
contract-creation record.

Post-state, read back from both chains: `latestWalletImpl()` is
`0xF1d46c0D…7683`; the paymaster proxy's ERC-1967 slot is `0x77003269…AA09`;
both impls report `SHRINCS_VERIFIER()` `0x650fE657…14B7`; the wallet impl
reports `erc1271Version()` 1; the factory owner is still the Safe and the
paymaster proxy owner still the operator. Wallets that existed before the
deploy stay on `-beta.3` until their owner upgrades.

The wallet implementation's runtime codehash differs per chain
(`0xa92d1ae9…2a6f` on Base, `0xd29c4a80…4490` on Ethereum): the EIP-712 cached
domain separator and chain id are immutables. The paymaster implementation's
codehash is the same on every chain.

Source verification on the mainnets: the wallet implementation is an exact
match on Etherscan on both chains and a full match on Sourcify. Etherscan's
API rejected it with a runtime-bytecode mismatch, as on the testnets; uploading
the same standard-JSON input (`forge verify-contract --show-standard-json-input`)
through Etherscan's web form succeeded. The paymaster implementation shows on
Etherscan as a similar match to the `-beta.3` implementation (the paymaster
code did not change; only immutable values differ) and is a full match on
Sourcify.

**Signature compatibility.** A `-beta.4` wallet rejects ABI-encoded stateless
signatures, and a `-beta.3` or earlier wallet rejects the fixed layout. The SDK
selects the encoding from the wallet's installed implementation address and
refuses an implementation it does not know (`UnknownWalletVersionError`). An
ERC-1271 signature issued before a wallet upgrades does not verify afterwards.

### `-beta.3` implementations (audit fixes) — PENDING: Base Sepolia first, then OP Sepolia and Base mainnet

The Shrincs implementations move to `V1.0.1-beta.3` for the audit-fix
generation: four-tree ERC-1271 isolation (the 1271 key is a full bundle whose
trees are spent in the registries; storage field `erc1271StatelessCommitment`
renamed in place to `erc1271PublicKeyCommitment`, same slot), two-party
`transferOwnership` with recipient acceptance, `renounceOwnership` disabled on
the paymaster, the codeless-verifier constructor check, and the never-revert
framing envelopes (INVARIANTS §19). Storage stays ERC-7201 append-only, so once
again **both proxies keep their addresses**; `02_DeployShrincs` deploys the two
new impls, vets the wallet impl, and `upgradeToAndCall`s the paymaster proxy in
place from `-beta.2` (the gate in `DeployShrincsBase` now accepts `-beta.1` or
`-beta.2` as the live predecessor). No re-init runs, so the tree each proxy
installed under `-beta.2` stays outside the registry, exactly as the
"Registry provenance" bullet in INVARIANTS §25 describes for `-beta.1`. The
`-beta.2` wallet impl stays vetted; existing wallets upgrade through the SDK
(`upgradeToAndCall` with `migrate`). The WalletFactory changed by one line
(`vetImplementation` checks code length, not codehash) but is NOT rolled: the
deploy has no in-place path for the factory proxy and the old check vets the
new impl fine. Its impl stays at `-beta.1`.

Predicted with `make predict-addresses` (operator `0xc68B…6A26`); the per-chain
block/tx records below are filled in as each broadcast lands. Ethereum
mainnet (1) received this generation fresh on 2026-09-17 — see its section
above.

- **Base Sepolia (84532)**: broadcast 2026-09-15 from commit `54003b1` ("bump
  salts to V1.0.1-beta.3") with `make deploy-shrincs-base-sepolia`; four txs,
  all in block 46859253, all succeeded: wallet impl `0x0801ad77…b7c1`
  (4,430,149 gas), vet `0x3f2aff9a…0be6` (89,061), paymaster impl
  `0x985d8ae4…eff4` (2,069,797), proxy `upgradeToAndCall` `0x74c20fe0…43ad`
  (36,192). Post-state: `latestWalletImpl()` is `0xc4E46528…35E7`, the
  paymaster proxy's ERC-1967 slot reads `0xAd31002F…6Ca4`, and
  `getShrincsVerifier()` is unchanged by the upgrade (commitment
  `0x538c6eb0…07bf`, epoch 0, budget 4096, 0 used). Note the hashes in
  `broadcast/…/84532/run-latest.json` are attached to the wrong `transactions[]`
  entries (a forge quirk); the on-chain receipts above are authoritative.
- **OP Sepolia (11155420)**: _pending_
- **Base mainnet (8453)**: broadcast 2026-09-16 from commit `992e8bc` with
  `make deploy-shrincs-base` (dry-run first via `make dryrun-shrincs-base`);
  four txs, all in block 51402228, all succeeded: wallet impl
  `0x32a4d677…6e45` (4,430,149 gas), vet `0x4a72cf1b…de11` (86,898), paymaster
  impl `0x0bb10609…74b2` (2,069,797), proxy `upgradeToAndCall`
  `0x4738f360…7e1d` (36,192). Both proxies were still operator-owned, so the
  script vetted and upgraded itself. Post-state: `latestWalletImpl()` is
  `0xc4E46528…35E7`, the paymaster proxy's ERC-1967 slot reads
  `0xAd31002F…6Ca4`, and `getShrincsVerifier()` is unchanged (the index-1
  graft, commitment `0x07275771…6857`, epoch 1, budget 4096). Same
  `run-latest.json` hash-mislabelling caveat as Base Sepolia; the on-chain
  receipts above are authoritative.

| | Address |
|---|---|
| ShrincsWallet impl (`…:Impl:V1.0.1-beta.3:` ‖ `PROFILE_ID`) | `0xc4E4652898bB12C4f0Ba9083829689B1963135E7` |
| ShrincsPaymaster impl (`…:Impl:V1.0.1-beta.3:` ‖ `PROFILE_ID`) | `0xAd31002F1a0ea4A1DbBA827b1eF0f15e9FF86Ca4` |
| ShrincsWallet impl `-beta.2` (superseded; still vetted) | `0x680840c831c6D147404a0e00edA08a5360564FBC` |
| ShrincsPaymaster impl `-beta.2` (retired once each proxy is upgraded away) | `0x5E4E4003118a0F8825494D76E86Db2ed654992d2` |

### `-beta.2` implementations (spent-tree registries) — testnets upgraded in place 2026-08-28

The Shrincs implementations move to `V1.0.1-beta.2` for the spent-tree
registries fix (a stateful or stateless tree can never be re-installed on a
wallet or paymaster — INVARIANTS §25; the same-key rotation that reset the
leaf bitmap). Storage is ERC-7201 append-only, so **both proxies keep their
addresses**; `02_DeployShrincs` now (a) deploys the two new impls, (b) vets the
wallet impl, and (c) `upgradeToAndCall`s the paymaster proxy in place (owner =
operator on the testnets, no re-init). The upgrade runs no initializer, so the
tree those two proxies installed under `-beta.1` stays absent from the new
registry and the on-chain guard does not bind on it. The "Registry provenance"
bullet in INVARIANTS §25 gives the scope and the operational mitigations. The
`-beta.1` wallet
impl stays vetted (not deprecated). The WalletFactory
code is unchanged, so its impl stays at `-beta.1`. Base mainnet gets the whole
generation fresh at these same addresses (done — see the Base mainnet section
above).

Broadcast 2026-08-28 from commit `4588879` ("bump salts") with
`make deploy-shrincs-<chain>`; four txs
per chain, all in one block, all verified on Etherscan:

- **Base Sepolia (84532)**, block 46054862: wallet impl
  `0x2398d3cb…6cb9b`, vet `0x624dcb67…1954`, paymaster impl `0xcff1d7a2…6dc7`,
  proxy `upgradeToAndCall` `0x55c3044b…1efd`.
- **OP Sepolia (11155420)**, block 48037763: wallet impl `0x806fdc66…bd54`,
  vet `0xcb5eba7e…03e4`, paymaster impl `0x77c526be…0696`, proxy
  `upgradeToAndCall` `0x66a1b279…0174`.

Post-state on both chains: the paymaster proxy's ERC-1967 slot reads
`0x5E4E4003…92d2`, `latestWalletImpl()` is `0x680840c8…4FBC`, and
`getShrincsVerifier()` is unchanged by the upgrade (commitment
`0x538c6eb0…07bf`, epoch 0, budget 4096, 0 used). The paymaster impl runtime
is byte-identical across the two chains; the wallet impl differs only by its
cached EIP-712 chain-id immutables. Receipts under `broadcast/`.

| | Address |
|---|---|
| ShrincsWallet impl (`…:Impl:V1.0.1-beta.2:` ‖ `PROFILE_ID`) | `0x680840c831c6D147404a0e00edA08a5360564FBC` |
| ShrincsPaymaster impl (`…:Impl:V1.0.1-beta.2:` ‖ `PROFILE_ID`) | `0x5E4E4003118a0F8825494D76E86Db2ed654992d2` |
| ShrincsWallet impl `-beta.1` (superseded; still vetted) | `0x076bF15aa48bf12a6D9f48b3b0D79875d4E1e094` |
| ShrincsPaymaster impl `-beta.1` (retired; proxy upgraded away) | `0xD0C56265b942160bb4470077f65123EE34E0Ee93` |

### `-beta.1` (initial deploy)

A **full redeploy of every contract on every chain**. Three things moved at
once: `script/Constants.sol` now pins the **V4** `SHRINCS256sKeccak` verifier
from hashsigs-solidity MR !26 (raw ERC-7913 signatures bound to the full
public-key commitment; `VERSION_TAG` v4; oak-02…15 audit fixes), which both
Shrincs implementations bake in as an immutable; the WalletFactory code changed
since the 2026-08-03 deploy (e3r commitment-bound deploy salts, deploy
authorization, codehash deprecation); and the V1.0.0 generation below was a
production-testing deployment, so rather than `upgradeToAndCall` its proxies in
place, the proxies move too and every wallet address derives fresh from the new
factory. CREATE3 ignores initcode and `CreateXHelpers` idempotent-skips an
occupied address, so every V1.0.0 / V1.0.0-beta preimage is retired. Impls
start at `V1.0.1-beta.1` rather than `-beta` because
`QUIP:ShrincsPaymaster:Impl:V1.0.1-beta:` was already consumed on the testnets
(see the retired table) and the suffix is kept uniform across impls.

Proxies carry a plain version (`V1.0.1` — a proxy is just a proxy);
implementations carry `V1.0.1-beta.1`, bumped npm-style (`-beta.2`, …) on any
relocation within the generation.

Deployed from commit `2342d9b` on 2026-08-27 on **Base Sepolia (84532)**
(`01_DeployFactory` block 46041802, `02_DeployShrincs` block 46042001) and
**OP Sepolia (11155420)** (`01` block 48025406, `02` block 48025453);
receipts under `broadcast/`. Every address landed exactly where
`PredictAddresses` said, and the runtime code is byte-identical across the two
chains except ShrincsWallet's cached EIP-712 immutables (domain separator +
chain id). On both chains the paymaster proxy was initialized with the
operator's freshly derived V4/HD verifier key — commitment
`0x538c6eb0aa2a22531068031057e7baac0b1d5dea46a8473bbe96c0aad4e807bf`,
`maxSignatures` 4096, derivation index 0; EntryPoint deposit/stake are not
funded yet. The verifier pair is live on both testnets — `cast code` runtime
hashes `0xe9319929…` (SHRINCS V4) and `0xe8d1cd07…` (SPHINCSPlusC V3) match
hashsigs-solidity's `DEPLOYMENTS.md` (OP Sepolia pair deployed 2026-08-27 from
the hashsigs-solidity checkout at `672cb90`, same operator), and the live
`VERSION_TAG` / `PROFILE_TAG` read back as v4 / `shrincs-256s-keccak`. Base
mainnet still needs hashsigs-solidity to deploy `SPHINCSPlusC256sKeccak:V3.0`
then `SHRINCS256sKeccak:V4.0` first; then `01_DeployFactory` →
`02_DeployShrincs` land at the same addresses (`02` refuses until the pinned
verifier hosts the expected `PROFILE_TAG`). Explorer source verification:
everything verified on OP Sepolia except the ShrincsWallet impl (Etherscan
rejected the automatic bytecode match — immutables; re-run with
`forge verify-contract` if needed).

| | Address |
|---|---|
| WalletFactory impl (`QUIP:WalletFactory:Impl:V1.0.1-beta.1`) | `0x77622e199DfF602f937fC5E5eB6479aE4b18161F` |
| **WalletFactory proxy** (`QUIP:WalletFactory:Proxy:V1.0.1`) | `0xA2B2F71456a799FCf4EF7A3111c4B96b3e928cc8` |
| ShrincsWallet impl (`…:Impl:V1.0.1-beta.1:` ‖ `PROFILE_ID`) | `0x076bF15aa48bf12a6D9f48b3b0D79875d4E1e094` |
| ShrincsPaymaster impl (`…:Impl:V1.0.1-beta.1:` ‖ `PROFILE_ID`) | `0xD0C56265b942160bb4470077f65123EE34E0Ee93` |
| **ShrincsPaymaster proxy** (`QUIP:ShrincsPaymaster:Proxy:V1.0.1`) | `0x430c8c89492E3541e141148Dd7a7D6dD432e5890` |
| SHRINCS256sKeccak verifier V4.0 (external, pinned) | `0xF2f9E6D692da41b089c3c261c41509669eEc5567` |
| SPHINCSPlusC256sKeccak V3.0 (its stateless delegate) | `0xe52707C5D76E2F7c3314cF3dcc340eB9BbAE3864` |

`src/v1/shrincs/addresses.ts`, `src/v1/addresses.json`,
`src/v1/shrincs/tests/addresses.test.ts` and
`deployments/bytecode/WalletFactory.sol/0x77622e19….json` describe this generation. The
dep is pinned to `672cb90`, the head of the open MR (now targeting `main`);
re-pin if it is rebased before merge. Withdraw the V1.0.0 paymaster's EntryPoint deposit/stake once the
new one is live.

## Live — V1.0.0 generation (CreateX-direct, sender-guarded) — superseded by the V1.0.1 redeploy above

The go-forward lineage: WalletFactory (UUPS) + SHRINCS family, deployed by
`script/01_DeployFactory.s.sol` → `script/02_DeployShrincs.s.sol`. Every
address is a function of (CreateX, `CANONICAL_OPERATOR`, salt preimage) — see
`script/Constants.sol` for the salts — and is identical on every chain the
operator deploys to. Verify locally with `make predict-addresses` (the operator
is pinned — no env vars needed).

**Live on Base mainnet (8453) as of 2026-08-03**, all five contracts verified on
Basescan. As of 2026-08-14 the factory and wallet halves are live at the same
canonical addresses on Base Sepolia (84532) and OP Sepolia (11155420) too; the
ShrincsPaymaster remains mainnet-only.

| | Base mainnet | Base Sepolia | OP Sepolia |
|---|---|---|---|
| WalletFactory impl | ✅ | ✅ | ✅ |
| WalletFactory proxy | ✅ | ✅ | ✅ |
| ShrincsWallet impl (vetted, `latestWalletImpl`) | ✅ | ✅ | ✅ |
| ShrincsPaymaster impl + proxy | ✅ | — | — |
| SHRINCS256sKeccak verifier | ✅ | ✅ | ✅ |

The WalletFactory *impl* predates this generation on the two testnets: its salt
never moved and its bytecode never referenced the verifier, so it kept its
address across the generation boundary. The prior generation also remains on
those chains — see *Superseded generation*.

| | Address |
|---|---|
| CANONICAL_OPERATOR | `0xc68B64770Da7914DEb0EF238b048a0Bf3B5f6A26` |
| WalletFactory impl (`V1.0.0-beta`; retired) | `0x738456Bc546b887764bD6C462FDA6d49bBcA0c9f` |
| **WalletFactory proxy** (`V1.0.0`; retired — wallets derived from it stay with it) | `0xdCD90563B912f82D2f23d5c7988B3Fec2da63471` |
| ShrincsWallet impl (`V1.0.0-beta`; retired) | `0x33d3949117c8Bba7A3637C96a564a817E00c5aE0` |
| ShrincsPaymaster impl (`V1.0.0-beta`; retired) | `0x995bDB6768F25822Faafb2c9b6Ad7Cf10CB6EEc3` |
| **ShrincsPaymaster proxy** (`V1.0.0`; retired) | `0x077C06913777777DfABf951a5A0F8CA665764ac9` |
| SHRINCS256sKeccak verifier (external; V2 — superseded by the pending V4 pin) | `0xE6F2970bA30d59e8288b7007bA755828372457c3` |


> The verifier is deployed by hashsigs-solidity's own CreateX scripts (its
> `DEPLOYMENTS.md`), not this repo — the Shrincs implementations pin it as an
> immutable, and `02_DeployShrincs` refuses to deploy unless the pinned
> address hosts the expected scheme (`PROFILE_TAG`). It is **live on Base
> mainnet (8453), Base Sepolia (84532) and OP Sepolia (11155420)** together with
> its stateless delegate `SPHINCSPlusC256sKeccak` at
> `0x97B3726F44e3B7521199CE4e0fC160A32A597d31`. The testnet copies were deployed
> on 2026-08-14 and are byte-identical to the mainnet ones.
> `dependencies/@quip.network/hashsigs-solidity` is pinned to rev `dd6fa9e`, the
> commit that build came from, so the artifact we compile matches the bytes on
> chain.

### Deployed transactions (Base mainnet, 8453)

Broadcast by `CANONICAL_OPERATOR` through CreateX's permissioned mode, so these
addresses were reachable by no other account. Two blocks, one per script.

| Artifact | Address | Tx | Block | Gas |
|---|---|---|---|---|
| WalletFactory impl | `0x738456Bc546b887764bD6C462FDA6d49bBcA0c9f` | `0x6803e47686aaec35f4c159e720b383743609d9f868a8f918433b83127c8cd64d` | 49485171 | 1,786,028 |
| WalletFactory proxy | `0xdCD90563B912f82D2f23d5c7988B3Fec2da63471` | `0xdc65e84bb3be3bb35edca6a3008a72768c42a23454fd568a83005d2f3a03cec9` | 49485171 | 195,629 |
| ShrincsWallet impl | `0x33d3949117c8Bba7A3637C96a564a817E00c5aE0` | `0x0bf64af71bd74bd501a35e5261588260c466a578c83669156f8f171060167b1e` | 49485205 | 3,883,195 |
| ↳ `vetImplementation` | (call on the factory) | `0x17bc8fd942bc364da2cefa5df73aea247463407b38a2c7ad245a189d71ee4813` | 49485205 | 101,824 |
| ShrincsPaymaster impl | `0x995bDB6768F25822Faafb2c9b6Ad7Cf10CB6EEc3` | `0x54a63c3f55b630baa857d6d6d5062309f5eb0a237eb8bb2bea424ebed7b747e6` | 49485205 | 1,742,504 |
| ShrincsPaymaster proxy | `0x077C06913777777DfABf951a5A0F8CA665764ac9` | `0x9a54e7f927fd39ceabf3191682e121df020bc23bb3c3d1fe96d79111b82478f6` | 49485205 | 251,696 |

Total 7,960,876 gas. Block 49485171 (`01_DeployFactory`) and 49485205
(`02_DeployShrincs`), 2026-08-03 12:21–12:22 UTC. All five contracts are
verified on Basescan.

> ⚠️ Do NOT read the per-transaction mapping out of
> `broadcast/*/8453/run-latest.json` — its `additionalContracts` field pairs
> hashes with the wrong addresses here, because every CreateX deploy is a `CALL`
> to the singleton rather than a `CREATE`. The table above was reconstructed
> from on-chain receipt logs and cross-checked against contract sizes.

Installed verifier state at deploy (`getShrincsVerifier()`): commitment
`0xd2f83c7986abe791212b6d399929aa7f17977d059d6d5d047bf3010072fbae72`,
`keyVersion` 0, `maxSignatures` 4096 (the hashsigs keygen ceiling),
`statefulLeavesUsed` 0.

> ⚠️ **Post-deploy state on 2026-08-03 — ownership handover pending.** Both the factory and the
> paymaster are still owned by the deploy EOA and have NOT been handed over to a
> post-quantum wallet, so a single ECDSA key can rotate the verifier, drain the
> deposit, and upgrade either implementation. The paymaster has no EntryPoint
> deposit and no stake, so it cannot sponsor anything and conformant bundlers
> will reject it. `creationFee` and `executeFee` are both 0.

### Deployed transactions (Base Sepolia 84532, OP Sepolia 11155420)

Same operator, same CreateX permissioned mode, on 2026-08-14. `01_DeployFactory`
broadcast a single transaction per chain: the WalletFactory impl was already at
its canonical address from the previous generation, so the idempotent path
skipped it and only the proxy went out. The wallet impl followed later the same
day via `script/DeployShrincsWallet.s.sol` — deploy + vet, no paymaster.

| Chain | Artifact | Tx | Block | Gas |
|---|---|---|---|---|
| 84532 | WalletFactory proxy | `0x0b7901fea5afa722592a9070326205c2c22b4a97056282aef337f7d527e84ce8` | 45464746 | 195,629 |
| 84532 | ShrincsWallet impl | `0xf9fee3c664f885e5d801647be07a8a52fc4ace95a3fdbbf8dcdbdd2e8a3728d5` | 45481568 | 3,883,195 |
| 84532 | ↳ `vetImplementation` | `0x8762fda46fd388c924e8539f2839bb8a378af0f50983b12416b8cb6f47abecb1` | 45481568 | 101,824 |
| 11155420 | WalletFactory proxy | `0xe147e53e3f8b104172f762cfe59abef0a20a38357cac8d3f90fb3644e6f28b0a` | 47447636 | 195,629 |
| 11155420 | ShrincsWallet impl | `0x6bb1c19b198957824b546b2795eb81f673dc6160aefc689cb7770c690174d350` | 47464469 | 3,883,195 |
| 11155420 | ↳ `vetImplementation` | `0x2494be8c719167fd3ede9f1695f850ec22f3f9180b2fb91034edd8a9824be192` | 47464469 | 101,824 |

Post-deploy state on both testnets: factory `owner()` and `latestWalletImpl()`
are the operator and `0x33d3949117c8Bba7A3637C96a564a817E00c5aE0`,
`getVettedCodeCount()` is 1, `MAX_FEE()` is 1e18.

> The ShrincsWallet **codehash differs per chain** even though the source and
> compiler settings are identical — OpenZeppelin's `EIP712` caches the chain id
> and the derived domain separator as immutables, so the deployed bytes are
> chain-scoped by construction. Blanking the immutable windows makes all three
> chains byte-identical to a local build. Vetting is keyed on codehash, which is
> why each chain must vet its own impl; the address is the same everywhere
> because CREATE3 ignores creation code.

> No ShrincsPaymaster on either testnet. `02_DeployShrincs` would deploy one, but
> it installs a stateful SHRINCS sponsorship key at `initialize`, and the key in
> `.env` is the one already installed on mainnet. Sharing a stateful hash-based
> key across chains is unsafe: each paymaster tracks its own leaf bitmap from
> zero, and `_domainSeparator()` folds in `block.chainid`, so the same leaf index
> signs *different* messages on two chains — a one-time-signature disclosure that
> leaks that leaf's key. Generate a separate key per testnet before deploying a
> paymaster there. `script/DeployShrincsWallet.s.sol` exists for exactly this
> case: the wallet half without the paymaster.

### Superseded generation (Base Sepolia 84532, OP Sepolia 11155420)

Live since 2026-07-29 and left in place. hashsigs moved its own deploys onto
sender-guarded CreateX salts, which relocated every verifier; because both
Shrincs implementations bake the verifier in as an immutable, their bytecode
changed and their salts had to move with it. The proxies and the wallet impl
were re-versioned at the same time so the whole set reads as one generation.

| | Address (superseded) |
|---|---|
| WalletFactory proxy | `0x6de121F7cc8b310aDBc957425B97e1C8dfcE3BE5` |
| ShrincsWallet impl | `0xb84a596A6fB567FC4634b4f49212410D1193140e` |
| ShrincsPaymaster impl | `0x71c976A2FCed1B5e9C171BAf029a12fdaf391f49` |
| ShrincsPaymaster proxy | `0xd258BA8ddEACe7A74184f368B7FDb55DDa53DcC5` |
| SHRINCS256sKeccak verifier | `0x9154dA0BA19600C543a8c5ed1B1c44af415B5688` |
| ShrincsPaymaster pair, pre-bundle-rework | `0xfc5b4E75CA03c260255523DbbF56e93F9cbB5c59` (impl), `0xE38420930EBD214FE8FEb403dd66F4887AEF76E8` (proxy) |

Every preimage behind those addresses is permanently occupied on those chains —
**never reuse one**. Two consequences worth stating plainly:

- **Wallet addresses move.** The factory proxy is the permanent factory
  identity: wallets bake it in as an immutable and CREATE3 wallet addressing
  derives from it. A new factory proxy means every user wallet derives to a new
  address. Wallets already deployed on the testnets stay with the old factory.
- **The testnets now carry both generations.** As of 2026-08-14 the current
  generation's factory and wallet halves live alongside the superseded set on
  both chains (the pinned verifier was deployed there first, which is what made
  it possible). They are still not a mirror of mainnet — no ShrincsPaymaster —
  and the chain-invariance property holds *within* a generation, not across
  them.

Withdraw the retired paymasters' EntryPoint deposits/stake; nothing should point
at them.

## v1.1 — canonical addresses (CREATE3 via the v1 Deployer)

All v1.1 contracts share the same addresses on every chain where the v1
Deployer is bootstrapped. Live on Base Sepolia as of 2026-06-03; other
CREATE3 chains require a v1.1 deploy to materialize. Computed before any
deploy is broadcast — run `make predict-addresses` to see them locally
with no env vars and no RPC.

| Contract | Address |
|---|---|
| Deployer (v1, reused) | `0xA1A3990Ea898123e4B107D0A2f614232bE428Ef1` |
| WOTSPlus | `0x7837b85Fa4D31a5af8FD28e66b18f156F66C3723` |
| QuipFactory | `0xd175378EC511e56BbffcC802375C6ad7d892c083` |
| QuipWallet (impl) | `0xDe0Eb22871dC0F51B0C625c9a4ff9e8D1ac96d64` |
| QuipPaymaster (impl) | `0x557453653005e6F35EA3265733f3F1c4643A1627` |
| QuipPaymaster (proxy, canonical) | `0xC4209cD353CF7B1dbBf6F6B4d08bC5461aC7E145` |

> The QuipPaymaster proxy is the user-facing paymaster address; the impl
> behind it is intentionally inert (`_disableInitializers()` runs in its
> constructor).
>
> The Deployer keeps its v1 salt — bumping the contract-host's address
> would break the cross-chain pin without a corresponding redeploy
> everywhere. Only the downstream contracts roll forward.

> ⚠️ **The WOTS+ family is sunset** (July 2026). `WOTSPlus`, `QuipWallet`, and
> `QuipPaymaster` above are the deprecated WOTS+ family — the deployed artifacts
> remain live and fully functional, but the source now lives under
> `contracts/deprecated/` (deploy scripts under `script/deprecated/`; SDK surface
> under the `./deprecated/*` npm subpaths). SHRINCS (`ShrincsWallet` +
> `ShrincsPaymaster`) is the go-forward family. The older **V0** trio
> (`Deployer`/`QuipFactory`/`QuipWallet` from SDK 0.1.x) is archived as
> uncompiled source under `contracts/deprecated/v0/`; see the v0.1.x section.

> ⚠️ **The go-forward factory (UUPS, renamed `WalletFactory`) supersedes the
> address above — and deploys through a new mechanism.** The factory became
> UUPS-upgradeable (impl + ERC-1967 proxy, like the paymaster), and in July
> 2026 the contract was renamed `QuipFactory` → **`WalletFactory`** and the
> deploy path moved to **CreateX-direct with sender-guarded salts** (see
> below) on fresh `V1.0.0-beta` salts (the interim `V2` salt strings were
> never broadcast, so no deployed address was orphaned). The V1.1 salt is
> retired because CREATE3 ignores initcode, so reusing it would resolve to
> the old non-upgradeable factory on chains where it exists. The new proxy
> address (the permanent factory identity — wallets bake it in, CREATE3
> wallet addressing derives from it) is recorded in the **Live** table at the
> top of this file. The `0xd175…` V1.1 factory above remains on Base Sepolia
> as a retired artifact under its historical name.

### Salts

**Live contracts** — sender-guarded CreateX preimages. The deployed address
is a function of (CreateX, `CANONICAL_OPERATOR`, preimage); only the operator
can consume the salt. The Shrincs *implementation* preimages append
`SHRINCSParams.PROFILE_ID` (= `keccak256("shrincs-256s-keccak")`, the
verifier's `PROFILE_TAG()`) so an impl built against a different
cryptographic scheme structurally lands at a different address.

**One scheme, two suffixes**, applied uniformly:

- **proxies → `V1.0.1`** — the generation's public identity, plain version (a
  proxy is just a proxy); code changes happen *under* it via UUPS.
- **implementations → `V1.0.1-beta.1.N`** — the churning half, replaced whenever
  the code or the pinned verifier changes; bumped npm-style (`-beta`, `-beta.1`,
  …) on every relocation within the generation.

Salt strings are **opaque preimages**: only uniqueness matters. `V1.0.0` is not
"newer than" `V1.0.0-beta` — they name different roles, not an ordering.

| Contract | Salt preimage |
|---|---|
| WalletFactory impl (UUPS) | `QUIP:WalletFactory:Impl:V1.0.1-beta.1` |
| WalletFactory proxy (canonical) | `QUIP:WalletFactory:Proxy:V1.0.1` |
| ShrincsWallet impl | `QUIP:ShrincsWallet:Impl:V1.0.1-beta.1:` ‖ `PROFILE_ID` |
| ShrincsPaymaster impl | `QUIP:ShrincsPaymaster:Impl:V1.0.1-beta.1:` ‖ `PROFILE_ID` |
| ShrincsPaymaster proxy | `QUIP:ShrincsPaymaster:Proxy:V1.0.1` |

Retired and permanently occupied — **never reuse**:

| Contract | Salt preimage | Occupied on |
|---|---|---|
| WalletFactory impl (pre-e3r code) | `QUIP:WalletFactory:Impl:V1.0.0-beta` | Base mainnet, Base Sepolia, OP Sepolia |
| WalletFactory proxy (V1.0.0 generation) | `QUIP:WalletFactory:Proxy:V1.0.0` | Base mainnet, Base Sepolia, OP Sepolia |
| ShrincsPaymaster proxy (V1.0.0 generation) | `QUIP:ShrincsPaymaster:Proxy:V1.0.0` | Base mainnet |
| ShrincsWallet impl (V2 verifier) | `QUIP:ShrincsWallet:Impl:V1.0.0-beta:` ‖ `PROFILE_ID` | Base mainnet, Base Sepolia, OP Sepolia |
| ShrincsPaymaster impl (V2 verifier) | `QUIP:ShrincsPaymaster:Impl:V1.0.0-beta:` ‖ `PROFILE_ID` | Base mainnet |

On Base Sepolia / OP Sepolia only:

| | Retired preimage |
|---|---|
| WalletFactory proxy | `QUIP:WalletFactory:Proxy:V1.0.0-beta` |
| ShrincsWallet impl | `QUIP:ShrincsWallet:V1.1:` ‖ `PROFILE_ID` |
| ShrincsPaymaster impl | `QUIP:ShrincsPaymaster:Impl:V1.0.1-beta:` ‖ `PROFILE_ID`, and `…:Impl:V1.1:` ‖ `PROFILE_ID` |
| ShrincsPaymaster proxy | `QUIP:ShrincsPaymaster:Proxy:V1.0.1-beta`, and `…:Proxy:V1.1` |

The WalletFactory *impl* preimage is unchanged and intentionally so: its
bytecode never referenced the verifier, so it keeps its address across the
generation boundary.

**Sunset WOTS+ era** — unguarded salts (`keccak256(preimage)`) consumed
through the deprecated Deployer; addresses depend only on (Deployer, salt).

| Contract | Salt preimage |
|---|---|
| Deployer (via CreateX, unchanged) | `QUIP:Deployer:V1` |
| WOTSPlus | `QUIP:WOTSPlus:V1.1` |
| QuipFactory (retired, non-upgradeable) | `QUIP:QuipFactory:V1.1` |
| QuipWallet impl | `QUIP:QuipWallet:V1.1` |
| QuipPaymaster impl | `QUIP:QuipPaymaster:Impl:V1.1` |
| QuipPaymaster proxy | `QUIP:QuipPaymaster:Proxy:V1.1` |

### CreateX-direct (live contracts)

Live contracts (`WalletFactory`, `ShrincsWallet`, `ShrincsPaymaster`)
deploy straight through the **CreateX** singleton at
`0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed` (pre-deployed on every chain
via Nick's-method presigned tx) — no in-repo deploy contract, no bootstrap
step. `script/CreateXHelpers.sol` implements the scheme; the release/predict
tooling (`scripts/release.ts`, `script/PredictAddresses.s.sol`) mirrors it.

Salt scheme (CreateX's `_parseSalt` layout, MsgSender + no-crosschain mode):

```
rawSalt     = bytes20(DEPLOY_OPERATOR) ‖ 0x00 ‖ bytes11(keccak256(preimage))
guardedSalt = keccak256(bytes32(uint160(DEPLOY_OPERATOR)) ‖ rawSalt)
address     = CREATE3(CreateX, guardedSalt)
```

- **Sender-guarded (squat-proof):** the raw salt embeds the operator's
  address, so CreateX only accepts it from `msg.sender == DEPLOY_OPERATOR`.
  Nobody else can consume a canonical salt on a fresh chain. (CREATE3
  ignores initcode — under the old permissionless Deployer, anyone could
  have deployed arbitrary code at a canonical address first, and the
  idempotent skip would have silently accepted it.)
- **A wrong caller does NOT revert.** CreateX's `_parseSalt` sees leading
  bytes matching neither `msg.sender` nor `address(0)`, falls through to the
  PERMISSIONLESS branch, and deploys *successfully* at a different address.
  The canonical address stays untouched — that is the squat-proofing — but
  the failure is silent, which is why `_createXDeploy` checks the broadcaster
  itself. Verified against the real singleton by
  `test_senderGuard_strangerLandsElsewhere_canonicalUntouched`.
- **Chain-invariant:** the 21st byte `0x00` opts out of CreateX's chainid
  binding, so the same (operator, preimage) lands at the same address on
  every chain. `0x01` would bind `block.chainid` and give per-chain
  addresses; `CreateXHelpers._rawSalt` writes the `0x00` explicitly and
  `_assertSaltLayout` refuses anything else.
- **API asymmetry to remember:** `CreateX.deployCreate3` consumes the RAW
  salt (and guards internally); address *prediction* consumes the GUARDED
  salt — offline via solady's `CREATE3.predictDeterministicAddress(guardedSalt,
  CreateX)` (CreateX uses the same CREATE3 proxy initcode), no RPC needed.

> ⚠️ **Every live canonical address is a function of `DEPLOY_OPERATOR`.**
> The operator key must sign each canonical deploy on each chain, forever —
> losing it means losing the ability to materialize the canonical addresses
> on new chains. Guard that key accordingly.

### The operator is pinned, not configured

`DeployConstants.CANONICAL_OPERATOR` (mirrored in
`src/v1/internal/createxSalts.ts`) hard-codes
`0xc68B64770Da7914DEb0EF238b048a0Bf3B5f6A26`. `DEPLOY_OPERATOR` is still read
from the environment, but must equal the pin or the run aborts.

This closes a silent failure. `require(vm.addr(PRIVATE_KEY) == DEPLOY_OPERATOR)`
only proves the env var and the key agree with *each other* — a stale or
mistyped operator plus its matching key predicts, deploys, and self-asserts a
perfectly consistent result, at an address nothing in this file publishes.

**Changing the operator re-derives every live address.** It is a four-part edit
that must land together, or the SDK will publish addresses that do not exist:

1. `DeployConstants.CANONICAL_OPERATOR` (`script/Constants.sol`)
2. `CANONICAL_OPERATOR` (`src/v1/internal/createxSalts.ts`)
3. the address tables in this file and the pins in `src/v1/shrincs/addresses.ts`
4. `make release` to regenerate `src/v1/addresses.json`

`test_publishedRegistry_matchesDerivation` and the SDK's `addresses.test.ts`
fail until all four agree.

> ⚠️ **A Safe/multisig operator is not a drop-in.** The broadcaster check reads
> `vm.addr(PRIVATE_KEY)`, and it works only because the EOA calls CreateX
> *directly*. Route the deploy through a Safe and CreateX sees the Safe as
> `msg.sender` while the salt still embeds the EOA — the permissionless branch,
> a different address. Moving the operator behind a contract means embedding the
> **Safe's** address in the salt, which changes every canonical address.

### Gates that run before any broadcast

| Gate | Catches |
|---|---|
| `DEPLOY_OPERATOR == CANONICAL_OPERATOR` | stale/mistyped operator — the silent wrong-address deploy |
| `vm.addr(PRIVATE_KEY) == DEPLOY_OPERATOR` | wrong signer; CreateX would take the permissionless branch without reverting |
| `_assertSaltLayout` | salt bytes 0–19 not the operator, or byte 20 not `0x00` (chain-invariance) |
| local prediction `==` `ICreateX.computeCreate3Address(guardedSalt)` | drift between our mirror of `_guard` and the singleton we are about to call |
| identity view calls on occupied addresses | stale or foreign code adopted by the idempotent skip — `MAX_FEE()` for the factory impl, `FACTORY()`/`SHRINCS_VERIFIER()` for the Shrincs impls, a non-zero ERC-1967 slot for both proxies |
| `deployed == expected` | any post-broadcast branch divergence |

Runtime codehash is deliberately **not** pinned: all three live artifacts carry
constructor-set immutables (`MAX_FEE`, `SHRINCS_VERIFIER`, `FACTORY`), so the
codehash is a function of the deploy params and no static pin is knowable. The
identity view calls read those same immutables directly instead. The codehash is
logged on the skip path for forensics only.

### Deployer bootstrap (sunset WOTS+ era)

The historical flow for the WOTS+ family, kept only to reproduce the
deployed artifacts (`contracts/deprecated/Deployer.sol`,
`script/deprecated/DeployDeployer.s.sol`). The Deployer *hosts* solady
CREATE3, so it can't deploy itself — it was bootstrapped via CreateX on an
**unguarded** salt: `keccak256("QUIP:Deployer:V1")` has its first 20 bytes
as random hash output (neither `msg.sender` nor `address(0)`), so CreateX's
guard hits the fallback branch `guardedSalt = keccak256(abi.encode(salt))`.
Any funded wallet can broadcast the bootstrap, and the address is the same
on every chain — but that permissionlessness is exactly the squatting
exposure the live sender-guarded scheme closes. Once the Deployer exists on
a chain, the WOTS+-era contracts deploy through it via solady CREATE3.

### Library linking

`QuipWallet` (the sunset WOTS+ implementation, `contracts/deprecated/wots/`)
calls into the `WOTSPlus` library at runtime — its compiled
bytecode contains a placeholder that must be replaced with WOTSPlus's
address before deploy. (`WalletFactory` no longer links WOTSPlus: the
WOTS+ decoupling removed its last dependency, so factory bytecode is
link-free.) Foundry handles the wallet linking via the
`[profile.deploy]` profile in `foundry.toml`:

```toml
[profile.deploy]
libraries = [
    "@quip.network/hashsigs-solidity-0.4.0/contracts/WOTSPlus.sol:WOTSPlus:0x7837b85Fa4D31a5af8FD28e66b18f156F66C3723"
]
```

Only the sunset WOTS+ scripts (under `script/deprecated/`) touch
`QuipWallet` bytecode and run under `FOUNDRY_PROFILE=deploy`; the live
numbered entrypoints link no libraries and need no profile.

### Deployment workflow

The live flow is two numbered scripts, run in order (both idempotent —
re-runs skip anything already deployed/vetted):

```
0. Predict addresses     make predict-addresses
                         # No RPC and no env vars needed — the operator is
                         # pinned (CANONICAL_OPERATOR). Every row must match
                         # the Live table above; a DEPLOY_OPERATOR that
                         # disagrees with the pin aborts instead of printing
                         # a plausible wrong address set.

1. Deploy factory        make deploy-factory-<chain>
                         # script/01_DeployFactory.s.sol: WalletFactory impl
                         # + ERC-1967 proxy via CreateX. PRIVATE_KEY must be
                         # DEPLOY_OPERATOR's key (sender-guarded salts).
                         # Requires DEPLOY_OPERATOR, FACTORY_OWNER, MAX_FEE.

2. Deploy Shrincs        make deploy-shrincs-<chain>
                         # script/02_DeployShrincs.s.sol: ShrincsWallet impl
                         # (vetted; becomes latestWalletImpl) + ShrincsPaymaster.
                         # Locates the factory at its canonical derived address
                         # only (no env override) and verifies it is an
                         # operator-owned ERC-1967 proxy before broadcasting.
                         # Requires SHRINCS_* in .env.
```

Ops utility: `IMPLEMENTATION=0x... make vet-impl-<chain>` — the factory
owner whitelists an already-deployed wallet impl (any family; idempotent).

Sunset WOTS+ family (optional, frozen under `script/deprecated/`):
`make deploy-deployer-<chain>` bootstraps the legacy `Deployer`, then
`make deploy-impl-<chain>` deploys a WOTSPlusImplementation through it
(`FOUNDRY_PROFILE=deploy`; per-chain targets set it automatically).
Note that vetting a WOTS+ impl AFTER the Shrincs deploy would flip
`latestWalletImpl` back to WOTS+ — the intended default is Shrincs.

`<chain>` is `base-sepolia`, `op-sepolia`, or `base` (mainnet); see Makefile for
the full list of per-chain targets. Step 1 is a no-op on a chain whose factory
is already live (both scripts are idempotent per-contract), so rolling only the
paymaster onto an existing chain is just step 2.

**Base mainnet** additionally has dry-run targets — `make dryrun-factory-base`
and `make dryrun-shrincs-base` — which simulate against a fork without
`--broadcast`, so nothing is sent on-chain. They pass `--sender
$(DEPLOY_OPERATOR)` but no `--private-key` flag; the scripts still read
`PRIVATE_KEY` from your `.env.deploy` to simulate the operator's broadcast and assert
`vm.addr(PRIVATE_KEY) == DEPLOY_OPERATOR`, so `PRIVATE_KEY` must be set. Run both
before either `deploy-*-base` and confirm the printed addresses match the Live
table above. `API_URL_BASE` must be a keyed provider: a
public endpoint times out mid-simulation. The sunset WOTS+ targets are
deliberately not mirrored for mainnet.

### Required environment variables

Put these in a project-local `.env` (Makefile auto-loads it), except
`PRIVATE_KEY`, which goes in `.env.deploy` (`chmod 600`). Only the deploy,
dry-run and vet targets load that file, and no target passes the key on a
command line. All addresses below are examples — substitute your actual
operator wallets.

```bash
# Chain RPC + Etherscan
API_URL_BASE_SEPOLIA=https://base-sepolia.g.alchemy.com/v2/<key>
ETHERSCAN_API_KEY=<your-etherscan-v2-key>      # works across all chains

# Wallet — one key for every step. Set this in .env.deploy, NOT .env: the
# deploy targets load that file, so `make deploy-factory-base-sepolia` etc.
# pick it up without any further arguments. For live-contract deploys PRIVATE_KEY MUST be the key of
# DEPLOY_OPERATOR (sender-guarded salts revert for any other sender).
PRIVATE_KEY=0x...

# ⚠️ The operator EVERY live canonical address derives from
# (WalletFactory, ShrincsWallet, ShrincsPaymaster). This key must sign
# each canonical deploy on each chain, forever — losing it means losing
# the ability to materialize the canonical addresses on new chains.
DEPLOY_OPERATOR=0x...

# Deploy-time owners / params
FACTORY_OWNER=0x...                            # controls vetImplementation
MAX_FEE=1000000000000000000                     # wallet creation fee cap (wei),
                                               # 1e18. MUST stay 1e18: it is a
                                               # constructor immutable of the
                                               # WalletFactory impl, and every live
                                               # chain already hosts the 1e18 build.
                                               # 01_DeployFactory asserts
                                               # MAX_FEE() == $MAX_FEE and aborts on
                                               # a mismatch.
SHRINCS_PAYMASTER_OWNER=0x...                  # 02_DeployShrincs
SHRINCS_VERIFIER_PUBLIC_KEY=0x...              # 02_DeployShrincs — abi-encoded
                                               # SHRINCS.PublicKey bundle from
                                               # gen-shrincs-paymaster-verifier.mjs;
                                               # initialize derives the commitment
                                               # + leaf budget from it on-chain.
                                               # ONE bundle per chain (HD network
                                               # level = chain id, index = epoch);
                                               # never reuse across chains.

# Sunset WOTS+ family only
DEPLOYER_ADDRESS=0xA1A3990Ea898123e4B107D0A2f614232bE428Ef1
PAYMASTER_OWNER=0x...                          # QuipPaymaster (WOTS+ era)

# Per-release (deploy-impl-* / vet-impl-* ONLY — the live deploy scripts
# derive the canonical factory address and accept no override)
FACTORY_ADDRESS=0x...
IMPLEMENTATION=0x...                           # filled in after deploy-impl
```

---

## v0.1.x — historical (CREATE2 via custom DeployDeployer at nonce=1)

`@quip.network/ethereum-sdk@0.1.7` and earlier (now vendored at `src/deprecated/v0`, npm subpath `./deprecated/v0`).
Deployer was bootstrapped via plain CREATE at nonce 1 from a fresh EOA;
downstream contracts used `keccak256("QUIP")` as the salt with no
per-contract versioning.

| Contract | Address |
|---|---|
| Deployer (v0) | `0xF768b4E4A314C9119587b8Cd35a89bDC228290b5` |
| WOTSPlus (v0) | `0x1Ad02caBfc65ed65FDF6da64108f04f71E2e8991` |
| QuipFactory (v0) | `0x4a5A444F3B12342Dc50E34f562DfFBf0152cBb99` |

Salt: `keccak256("QUIP")` = `0xd9fb07cc22ea59a9164c9fbaf3b898b3e6c5190454c06259cf5c99c889dc63f4`.
Live on Ethereum, Base, Optimism, Degen as of `0.1.7`.

The corresponding committed release bytecode lives under
`deployments/bytecode-v0-historical/` (archived; not consumed by any v1
script). The Solidity source is archived, byte-identical to tag `v0.1.7`,
under `contracts/deprecated/v0/` (excluded from the Foundry build, solhint
and prettier; see its README).
