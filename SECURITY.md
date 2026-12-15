# Security & Zero-Custody Policy

`lido-stvaults-risk-mcp` is strictly **non-custodial and read-only**:

1. **Zero Private Keys / Zero Signing**: The codebase never accepts, reads, stores, or transmits private keys, seed phrases, keystore files, or RPC signing calls (`eth_sendTransaction`, `eth_sendRawTransaction`, `eth_sign`). An automated AST security test in `tests/test_live_mainnet_and_security.py` enforces this invariant on every CI run.
2. **Unsigned Calldata Only**: When preparing `LazyOracle.updateVaultData(...)` transactions for stale Lido V3 `stVaults`, the tool verifies the OpenZeppelin `StandardMerkleTree` proof locally against on-chain `LazyOracle.latestReportData().treeRoot`, runs a read-only `eth_call` simulation against Ethereum Mainnet, and outputs **unsigned calldata + Safe Transaction Builder v1.0 JSON + hardware-wallet CLI templates** (`cast send --ledger`).
3. **Hardened IPFS & HTTPS Fetching**: Network requests enforce `https://` only (including custom redirect handling that blocks `http://` downgrades and loopback/private/link-local IP targets), validate CIDv0/CIDv1 syntax (`\A(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{50,120})\Z`) to prevent SSRF/path traversal, enforce a hard `10 MiB` response byte ceiling, and reject any payload whose `tree[0]` root does not match on-chain `LazyOracle.latestReportData().treeRoot` bit-for-bit.
4. **Zero Telemetry**: No analytics, tracking beacons, or external logging endpoints exist anywhere in this package.

## Reporting a Vulnerability

Please open a GitHub Security Advisory on `https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp/security/advisories` or contact `wuhuplus@gmail.com`.
