.PHONY: build test clean format lint lint-fix snapshot gas install update release \
       deploy-deployer deploy-wotsplus deploy-factory deploy-shrincs \
       deploy-shrincs-wallet deploy-impl vet-impl predict-addresses \
       predict-base-sepolia deploy-deployer-base-sepolia \
       deploy-factory-base-sepolia deploy-shrincs-base-sepolia \
       dryrun-shrincs-base-sepolia dryrun-shrincs-op-sepolia \
       deploy-shrincs-wallet-base-sepolia \
       deploy-impl-base-sepolia vet-impl-base-sepolia \
       predict-op-sepolia deploy-deployer-op-sepolia \
       deploy-factory-op-sepolia deploy-shrincs-op-sepolia \
       deploy-shrincs-wallet-op-sepolia \
       deploy-impl-op-sepolia vet-impl-op-sepolia \
       predict-base dryrun-factory-base dryrun-shrincs-base \
       deploy-factory-base deploy-shrincs-base vet-impl-base \
       dryrun-latest-impls-base deploy-latest-impls-base \
       dryrun-latest-impls-mainnet deploy-latest-impls-mainnet \
       predict-bsc dryrun-factory-bsc deploy-factory-bsc \
       dryrun-shrincs-wallet-bsc deploy-shrincs-wallet-bsc \
       dryrun-shrincs-bsc deploy-shrincs-bsc vet-impl-bsc \
       predict-bsc-testnet dryrun-factory-bsc-testnet deploy-factory-bsc-testnet \
       dryrun-shrincs-wallet-bsc-testnet deploy-shrincs-wallet-bsc-testnet \
       dryrun-shrincs-bsc-testnet deploy-shrincs-bsc-testnet vet-impl-bsc-testnet \
       fund-deployer drain-deployer balance \
       storage-layout-snapshot storage-layout-check

# ── Auto-load .env ────────────────────────────────────────────────
# Loads KEY=VALUE pairs from .env into Make's variable space and exports
# them so child processes (forge, npx, …) see them. Values must be
# unquoted (Make doesn't do shell-style parsing) — e.g.
#   DEPLOY_OPERATOR=0xab12…
#   API_URL_BASE_SEPOLIA=https://base-sepolia.g.alchemy.com/v2/…
# A missing .env is silently ignored — the unscoped `make build`,
# `make test`, etc. don't need any of these.
#
# .env holds NO signing keys: every recipe, test and tool sees it.
ifneq (,$(wildcard ./.env))
    include .env
    export
endif

# ── Signing keys (.env.deploy) ────────────────────────────────────
# PRIVATE_KEY and the SHRINCS secrets live in .env.deploy. Only the recipes
# that sign or simulate a signer load it, by starting with $(WITH_DEPLOY_ENV).
# The SHELL reads the file, never make, so a key is never part of a command
# line make can print (`make -n` included). A recipe that needs a key on a
# command line writes `$$PRIVATE_KEY` (expanded by the shell), never
# `$(PRIVATE_KEY)`. Values must be unquoted KEY=VALUE lines, as in .env.
# A missing .env.deploy is ignored, so keys already in the environment work.
WITH_DEPLOY_ENV = if [ -f ./.env.deploy ]; then set -a; . ./.env.deploy; set +a; fi;

# ── Build & Test ──────────────────────────────────────────────────

build:
	forge build

test:
	forge test

test-v:
	forge test -vvv

test-unit:
	node --experimental-vm-modules node_modules/jest/bin/jest.js --config jest.config.cjs

clean:
	forge clean
	rimraf dist out cache_forge

format:
	prettier --write "**/*.{ts,js,json,sol}"

lint:
	npx solhint 'contracts/**/*.sol'

lint-fix:
	npx solhint --fix 'contracts/**/*.sol'

snapshot:
	forge snapshot

gas:
	forge test --gas-report

# ── Storage Layout ────────────────────────────────────────────────
# Snapshot the WOTSPlusImplementation ERC-7201 namespace layout (`WOTSPlusStorage.Layout`)
# via the test-only probe contract `WOTSPlusImplementationLayoutProbe`. ERC-7201 namespaced
# storage is invisible to `forge inspect storageLayout` directly because it
# isn't a top-level state variable; the probe wraps the struct as a public
# state var so solc emits the full per-field slot/offset/type breakdown.
#
# The pipeline strips solc-internal IDs (`astId`, struct-name suffixes like
# `t_struct(Foo)1234_storage` → `t_struct(Foo)_storage`) so the fixture is
# stable across recompilations and only flips when actual layout changes.
#
# Usage:
#   make storage-layout-snapshot  # regenerate fixture (after intentional change)
#   make storage-layout-check     # CI gate; fails on drift
STORAGE_LAYOUT_FIXTURE := test/deprecated/fixtures/WOTSPlusImplementation.storageLayout.json
STORAGE_LAYOUT_NORMALIZE := walk(if type == "object" and has("astId") then del(.astId) else . end) \
	| walk(if type == "string" then gsub("t_struct\\((?<n>[^)]+)\\)\\d+_storage"; "t_struct(\(.n))_storage") else . end) \
	| .types |= with_entries(.key |= sub("t_struct\\((?<n>[^)]+)\\)\\d+_storage"; "t_struct(\(.n))_storage"))

storage-layout-snapshot:
	forge inspect WOTSPlusImplementationLayoutProbe storageLayout --json \
		| jq '$(STORAGE_LAYOUT_NORMALIZE)' > $(STORAGE_LAYOUT_FIXTURE)
	@echo "✅ Wrote $(STORAGE_LAYOUT_FIXTURE)"

storage-layout-check:
	@forge inspect WOTSPlusImplementationLayoutProbe storageLayout --json \
		| jq '$(STORAGE_LAYOUT_NORMALIZE)' \
		| diff -u $(STORAGE_LAYOUT_FIXTURE) - \
		|| (echo ""; echo "❌ Storage layout drift detected."; \
		    echo "   Run 'make storage-layout-snapshot' if the change is intentional."; \
		    exit 1)
	@echo "✅ Storage layout matches fixture."

# ── Dependencies ──────────────────────────────────────────────────

install:
	forge soldeer install
	npm install

update:
	forge soldeer update

# ── SDK ───────────────────────────────────────────────────────────

release:
	forge build && npx tsx scripts/release.ts

copy-abi:
	node scripts/copy-abi.js

sdk:
	forge build && npm run copy-abi && tsc -p tsconfig.build.json

# ── Deploy (requires RPC_URL; PRIVATE_KEY from .env.deploy) ──────
# The live scripts read PRIVATE_KEY from the environment themselves and broadcast
# with it, so they take no --private-key flag. The sunset WOTS+ scripts keep the
# flag (forge needs a sender to deploy their linked library).

deploy-deployer:
	@$(WITH_DEPLOY_ENV) forge script script/deprecated/DeployDeployer.s.sol --rpc-url $$RPC_URL --private-key $$PRIVATE_KEY --broadcast

deploy-wotsplus:
	@$(WITH_DEPLOY_ENV) forge script script/deprecated/DeployWOTSPlus.s.sol --rpc-url $$RPC_URL --private-key $$PRIVATE_KEY --broadcast

deploy-factory:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol --rpc-url $$RPC_URL --broadcast

deploy-shrincs:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol --rpc-url $$RPC_URL --broadcast

# Wallet impl + vetting only (no ShrincsPaymaster) — see DeployShrincsWallet.s.sol
deploy-shrincs-wallet:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol --rpc-url $$RPC_URL --broadcast

deploy-impl:
	@$(WITH_DEPLOY_ENV) FOUNDRY_PROFILE=deploy forge script script/deprecated/DeployImplementation.s.sol --rpc-url $$RPC_URL --private-key $$PRIVATE_KEY --broadcast

vet-impl:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol --rpc-url $$RPC_URL --broadcast

predict-addresses:
	forge script script/PredictAddresses.s.sol

# ── Per-chain deploy convenience targets ──────────────────────────
# Each target maps to a [rpc_endpoints] alias in foundry.toml and reads
# its env vars from .env (signing keys from .env.deploy). Required keys:
#   PRIVATE_KEY             (in .env.deploy, NOT .env) operator wallet (signs
#                           every broadcast — bootstrap,
#                           infra deploy, impl deploy, vetting). For live-contract
#                           deploys this MUST be DEPLOY_OPERATOR's key.
#   DEPLOY_OPERATOR         ⚠️ every LIVE canonical address (WalletFactory,
#                           Shrincs*) is a function of this address — sender-
#                           guarded CreateX salts; guard the key
#                           (deploy-factory-*, deploy-shrincs-*). PINNED as
#                           DeployConstants.CANONICAL_OPERATOR: this var must
#                           equal the pin or the run aborts. predict-* needs
#                           no env vars at all.
#   DEPLOYER_ADDRESS        bootstrapped Deployer contract address (e.g. the
#                           canonical 0xA1A3990E…) — sunset WOTS+ family only
#   FACTORY_OWNER           WalletFactory initial owner (deploy-factory-* only)
#   MAX_FEE                 WalletFactory creation fee in wei (deploy-factory-* only)
#   PAYMASTER_OWNER         QuipPaymaster proxy initial owner — sunset WOTS+ only
#   SHRINCS_PAYMASTER_OWNER / SHRINCS_VERIFIER_COMMITMENT /
#   SHRINCS_VERIFIER_MAX_SIGNATURES   ShrincsPaymaster init. Needed by
#                           deploy-shrincs-* only — NOT by
#                           deploy-shrincs-wallet-*, which deploys and vets
#                           the wallet impl and no paymaster, so it needs
#                           just PRIVATE_KEY + DEPLOY_OPERATOR.
#   FACTORY_ADDRESS         existing WalletFactory address (deploy-impl-*,
#                           vet-impl-* ONLY — deploy-shrincs-* derives the
#                           canonical address from DEPLOY_OPERATOR, no override)
#   IMPLEMENTATION          wallet impl address to vet (vet-impl-* only)
#   API_URL_BASE_SEPOLIA    https://… RPC endpoint
#   ETHERSCAN_API_KEY       Etherscan v2 key (used for --verify)

predict-base-sepolia:
	forge script script/PredictAddresses.s.sol --rpc-url base_sepolia

deploy-deployer-base-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/deprecated/DeployDeployer.s.sol \
	  --rpc-url base_sepolia \
	  --private-key $$PRIVATE_KEY \
	  --broadcast --verify

deploy-factory-base-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url base_sepolia \
	  --broadcast --verify

# Simulates the whole run against the live chain and broadcasts nothing. Run it
# before deploy-shrincs-base-sepolia: the verifier-identity and ownership checks
# fail here, before anything is signed.
dryrun-shrincs-base-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url base_sepolia \
	  --sender $(DEPLOY_OPERATOR)

deploy-shrincs-base-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url base_sepolia \
	  --broadcast --verify

deploy-shrincs-wallet-base-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol \
	  --rpc-url base_sepolia \
	  --broadcast --verify

deploy-impl-base-sepolia:
	@$(WITH_DEPLOY_ENV) FOUNDRY_PROFILE=deploy forge script script/deprecated/DeployImplementation.s.sol \
	  --rpc-url base_sepolia \
	  --private-key $$PRIVATE_KEY \
	  --broadcast --verify

vet-impl-base-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol \
	  --rpc-url base_sepolia \
	  --broadcast

predict-op-sepolia:
	forge script script/PredictAddresses.s.sol --rpc-url op_sepolia

deploy-deployer-op-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/deprecated/DeployDeployer.s.sol \
	  --rpc-url op_sepolia \
	  --private-key $$PRIVATE_KEY \
	  --broadcast --verify

deploy-factory-op-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url op_sepolia \
	  --broadcast --verify

# Simulates the whole run against the live chain and broadcasts nothing. Run it
# before deploy-shrincs-op-sepolia: the verifier-identity and ownership checks
# fail here, before anything is signed.
dryrun-shrincs-op-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url op_sepolia \
	  --sender $(DEPLOY_OPERATOR)

deploy-shrincs-op-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url op_sepolia \
	  --broadcast --verify

deploy-shrincs-wallet-op-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol \
	  --rpc-url op_sepolia \
	  --broadcast --verify

deploy-impl-op-sepolia:
	@$(WITH_DEPLOY_ENV) FOUNDRY_PROFILE=deploy forge script script/deprecated/DeployImplementation.s.sol \
	  --rpc-url op_sepolia \
	  --private-key $$PRIVATE_KEY \
	  --broadcast --verify

vet-impl-op-sepolia:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol \
	  --rpc-url op_sepolia \
	  --broadcast

# ── Base MAINNET (8453) ───────────────────────────────────────────
# Real funds. `API_URL_BASE` must be a keyed provider — a public endpoint
# times out mid-simulation on a forked run and can strand a broadcast.
#
# Dry-run FIRST (no key, no --broadcast); the printed addresses must match the
# Live table in DEPLOYMENTS.md exactly:
#   make dryrun-factory-base
#   make dryrun-shrincs-base
#
# The sunset WOTS+ targets (deploy-deployer-*, deploy-impl-*) are deliberately
# NOT mirrored here: that family is frozen and must not reach mainnet. Vetting
# a WOTS+ impl would also flip `latestWalletImpl` away from Shrincs.

predict-base:
	forge script script/PredictAddresses.s.sol --rpc-url base

dryrun-factory-base:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url base \
	  --sender $(DEPLOY_OPERATOR)

dryrun-shrincs-base:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url base \
	  --sender $(DEPLOY_OPERATOR)

deploy-factory-base:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url base \
	  --broadcast --verify

deploy-shrincs-base:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url base \
	  --broadcast --verify

vet-impl-base:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol \
	  --rpc-url base \
	  --broadcast

# The WalletFactory here is owned by a Safe, so `deploy-shrincs-base` (which
# vets in the same run) cannot be used for a new implementation generation.
# These deploy the wallet + paymaster implementations, upgrade the paymaster
# proxy when the operator owns it, and print the `vetImplementation`
# transaction for the Safe. Dry-run FIRST.
dryrun-latest-impls-base:
	@$(WITH_DEPLOY_ENV) forge script script/DeployLatestImplementations.s.sol \
	  --rpc-url base \
	  --sender $(DEPLOY_OPERATOR)

deploy-latest-impls-base:
	@$(WITH_DEPLOY_ENV) forge script script/DeployLatestImplementations.s.sol \
	  --rpc-url base \
	  --broadcast --verify

# ── Ethereum MAINNET (1) ──────────────────────────────────────────
# Real funds; L1 gas. Same rules as Base mainnet: `API_URL_MAINNET` must be a
# keyed provider, dry-run FIRST and compare the printed addresses to the Live
# table in DEPLOYMENTS.md (they are chain-independent), then broadcast. The
# SHRINCS verifier pair is deployed from hashsigs-solidity's own scripts
# BEFORE step 2 (`02_DeployShrincs` refuses to run against an empty verifier).
# The sunset WOTS+ targets are deliberately not mirrored here.

predict-mainnet:
	forge script script/PredictAddresses.s.sol --rpc-url mainnet

dryrun-factory-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url mainnet \
	  --sender $(DEPLOY_OPERATOR)

dryrun-shrincs-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url mainnet \
	  --sender $(DEPLOY_OPERATOR)

deploy-factory-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url mainnet \
	  --broadcast --verify

deploy-shrincs-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url mainnet \
	  --broadcast --verify

vet-impl-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol \
	  --rpc-url mainnet \
	  --broadcast

# Safe-owned factory: see the note above `dryrun-latest-impls-base`.
dryrun-latest-impls-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/DeployLatestImplementations.s.sol \
	  --rpc-url mainnet \
	  --sender $(DEPLOY_OPERATOR)

deploy-latest-impls-mainnet:
	@$(WITH_DEPLOY_ENV) forge script script/DeployLatestImplementations.s.sol \
	  --rpc-url mainnet \
	  --broadcast --verify

# ── BNB Chain MAINNET (56) ──────────────────────────────────────
# Real funds; fees are in BNB. Same rules as the other mainnets: `API_URL_BSC`
# must be a keyed provider, dry-run FIRST and compare the printed addresses to
# the Live table in DEPLOYMENTS.md (they are chain-independent), then broadcast.
# The SHRINCS verifier pair is deployed from hashsigs-solidity's own scripts
# BEFORE step 2. `MAX_FEE` is a factory-implementation immutable in native
# units (wei of BNB here): set it deliberately for this chain before
# `deploy-factory-bsc`. The sunset WOTS+ targets are deliberately not mirrored.

predict-bsc:
	forge script script/PredictAddresses.s.sol --rpc-url bsc

dryrun-factory-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url bsc \
	  --sender $(DEPLOY_OPERATOR)

deploy-factory-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url bsc \
	  --broadcast --verify

# Wallet implementation + vetting, no ShrincsPaymaster.
dryrun-shrincs-wallet-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol \
	  --rpc-url bsc \
	  --sender $(DEPLOY_OPERATOR)

deploy-shrincs-wallet-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol \
	  --rpc-url bsc \
	  --broadcast --verify

# Full step 2 (wallet implementation + ShrincsPaymaster). Needs a verifier key
# generated for THIS chain id (`scripts/gen-shrincs-paymaster-verifier.mjs`);
# never reuse another chain's bundle.
dryrun-shrincs-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url bsc \
	  --sender $(DEPLOY_OPERATOR)

deploy-shrincs-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url bsc \
	  --broadcast --verify

vet-impl-bsc:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol \
	  --rpc-url bsc \
	  --broadcast

# ── BNB Chain testnet (97) ──────────────────────────────────────
# `API_URL_BSC_TESTNET` is the RPC endpoint. Same flow as BNB Chain mainnet.

predict-bsc-testnet:
	forge script script/PredictAddresses.s.sol --rpc-url bsc_testnet

dryrun-factory-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url bsc_testnet \
	  --sender $(DEPLOY_OPERATOR)

deploy-factory-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/01_DeployFactory.s.sol \
	  --rpc-url bsc_testnet \
	  --broadcast --verify

# Wallet implementation + vetting, no ShrincsPaymaster.
dryrun-shrincs-wallet-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol \
	  --rpc-url bsc_testnet \
	  --sender $(DEPLOY_OPERATOR)

deploy-shrincs-wallet-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/DeployShrincsWallet.s.sol \
	  --rpc-url bsc_testnet \
	  --broadcast --verify

# Full step 2 (wallet implementation + ShrincsPaymaster). Needs a verifier key
# generated for THIS chain id (`scripts/gen-shrincs-paymaster-verifier.mjs`);
# never reuse another chain's bundle.
dryrun-shrincs-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url bsc_testnet \
	  --sender $(DEPLOY_OPERATOR)

deploy-shrincs-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/02_DeployShrincs.s.sol \
	  --rpc-url bsc_testnet \
	  --broadcast --verify

vet-impl-bsc-testnet:
	@$(WITH_DEPLOY_ENV) forge script script/VetImplementation.s.sol \
	  --rpc-url bsc_testnet \
	  --broadcast

# ── Utility Scripts ───────────────────────────────────────────────

fund-deployer:
	@$(WITH_DEPLOY_ENV) npx tsx scripts/fundDeployer.cts

drain-deployer:
	@$(WITH_DEPLOY_ENV) npx tsx scripts/drainDeployer.cts

balance:
	@$(WITH_DEPLOY_ENV) npx tsx scripts/balance.cts
