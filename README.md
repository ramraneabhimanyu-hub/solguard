# SolGuard v0.4

<a href="https://github.com/ramraneabhimanyu-hub/solguard/actions/workflows/ci.yml"><img src="https://github.com/ramraneabhimanyu-hub/solguard/actions/workflows/ci.yml/badge.svg" alt="SolGuard CI" /></a>

**Live Cyber SOC Demo:** https://solguard-xi.vercel.app

Zero-dependency Node.js 22 CLI & Cyber SOC Web Dashboard combining **live Solana Mainnet/Devnet RPC risk inspection** with **cross-file Anchor Rust defensive pre-auditing** and **SARIF 2.1.0 CI export**.

<img src="docs/solguard-pyusd.png" alt="SolGuard Live PYUSD Token-2022 Risk X-Ray" width="100%" />

## Why SolGuard?
Existing Solana static analyzers only lint single `.rs` files offline and never inspect live on-chain state. SolGuard bridges both layers:
- **Live On-Chain X-Ray (Solana JSON-RPC):** Flags upgradeable `BPFLoaderUpgradeable` programs, active Mint/Freeze authorities, and high-risk **Token-2022 extensions** (`PermanentDelegate`, `TransferHook`, `TransferFeeConfig`, `DefaultAccountState`).
- **Cross-File Anchor Rust Scanner (`SG-001`..`SG-009`):** Detects unchecked `AccountInfo`, `init_if_needed`, non-canonical PDAs, unchecked arithmetic, legacy `token::transfer`, and suppresses false positives when cross-file CPI / `remaining_accounts` validators exist.
- **GitHub Code Scanning Ready:** Native `--sarif` (SARIF 2.1.0) output for CI pipelines.
- **Zero-Dependency Cyber SOC Dashboard:** Hosted live at https://solguard-xi.vercel.app (or run locally via `npm start`) with animated SVG safety gauge, Anchor Rust Lab, 60s RPC cache, and 3-way Mainnet Showdown.

## Quick Start (Node.js 22+)

    # 1. Inspect a live Solana Program or Token-2022 Mint
    node bin/solguard.mjs inspect 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo
    node bin/solguard.mjs inspect JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4

    # 2. Scan an Anchor Rust repo & export SARIF 2.1.0
    node bin/solguard.mjs scan ./programs --sarif > solguard.sarif

    # 3. Launch the Cyber SOC Web Dashboard (http://localhost:3777)
    npm start

    # 4. Run test suite
    npm test

## License
MIT