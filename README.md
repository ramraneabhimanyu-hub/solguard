# SolGuard — Live On-Chain + Anchor Rust Defensive Security Scanner for Solana

SolGuard is a zero-dependency Node.js CLI & defensive security agent for Solana builders and auditors. Unlike offline-only Rust linters, SolGuard combines live Solana Mainnet/Devnet RPC inspection (program upgradeability & Token-2022 extension risks) with fast Anchor Rust static security checks.

## Why SolGuard?
- Live On-Chain Risk X-Ray: Detects upgradeable BPFLoaderUpgradeable authorities (immutable vs. active authority) and Token-2022 risky extensions (PermanentDelegate, TransferHook, TransferFeeConfig, active Mint/Freeze authorities) directly via Solana JSON-RPC.
- Anchor & Token-2022 Pre-Audit: Fast deterministic scanner catching missing CHECK comments, init_if_needed re-init risks, non-canonical create_program_address, unchecked remaining_accounts, raw CPI invoke, unchecked balance arithmetic, and legacy token::transfer calls.
- Zero Dependencies: Pure Node.js 22 ESM + native fetch — runs instantly in local dev and CI.

## Quick Start
- Inspect USDC Mint: node bin/solguard.mjs inspect EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
- Inspect Jupiter v6 Program: node bin/solguard.mjs inspect JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
- Scan Anchor Repo: node bin/solguard.mjs scan ./path/to/anchor-project
- JSON Output: node bin/solguard.mjs inspect <ADDRESS> --json
- Run Tests: node --test

## Roadmap (Superteam Agentic Engineering Grant MVP)
- [x] v0.1: Live Solana Mainnet/Devnet RPC Program & Token-2022 Inspector + 9 Anchor Rust Rules + Unit Tests
- [ ] v0.2: Cross-file CPI & caller-context 3-Gate Defensive Critic (eliminates single-file false positives)
- [ ] v0.3: Zero-install Web Dashboard (paste Program ID / Mint / GitHub URL -> instant Risk Scorecard + SARIF export)

## License
MIT
