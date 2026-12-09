# Audit reports

This folder holds every audit report that covers the code in this repository. File names follow `audit-<subject>-<auditor>-<date>.pdf`.

| Report | Auditor | Date | Audited commit | Scope |
|---|---|---|---|---|
| [audit-quipwallet-xoredtwice-2025-05.pdf](audit-quipwallet-xoredtwice-2025-05.pdf) | xoredtwice (external) | 2025-05 | `c4c2e64` | `Deployer`, `QuipFactory` and `QuipWallet`, the WOTS+ wallet family. The report also covers `WOTSPlus` in hashsigs-solidity at `e542347`. |
| [audit-quipwallet-internal_pass1-2026-05-08.pdf](audit-quipwallet-internal_pass1-2026-05-08.pdf) | Quip Network (internal) | 2026-05-08 | See the report | Ethereum SDK, initial report. |
| [audit-quip-network-oak-security-2026-09-24.pdf](audit-quip-network-oak-security-2026-09-24.pdf) | Oak Security (external) | 2026-09-24 | `800fa8d8d1` | `WalletFactory`, `ShrincsWallet` and `ShrincsPaymaster`. The report also covers hashsigs-solidity at `90df8e9ba7` and quip-swap-solidity at `b6af8ff2cb`. |
| [audit-quipwallet-internal_pass2-2026-10-01.pdf](audit-quipwallet-internal_pass2-2026-10-01.pdf) | Quip Network (internal) | 2026-10-01 | See the report | Ethereum SDK, second pass. |

The xoredtwice report carries no date. The date in its file name is the month of the latest commit that it audits. At that time this repository was named `quip-solidity`.
