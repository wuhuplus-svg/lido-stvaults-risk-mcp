# Lido V3 `stVaults`, 14-Day `LazyOracle` Merkle Verifier & `stETH` Exit-Liquidity Risk MCP (`lido-stvaults-risk-mcp` `v0.2.0`)

> **100% read-only, zero-custody MCP server, CLI, and live cryptographic audit feed for Lido V3 `stVaults` (`VaultHub`, `OperatorGrid`, 14-day `LazyOracle` IPFS Merkle proof chains, fee obligations & beacon deposit pauses), `stETH` `WithdrawalQueueERC721` vs. multi-DEX optimal exit routing (`Fluid DEX` + `Curve` + `Uniswap V3`), and `DualGovernance` rage-quit risk on Ethereum Mainnet.**

[![Version: 0.2.0](https://img.shields.io/badge/version-0.2.0-0ea5e9.svg)](https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Custody: Zero-Key Read-Only](https://img.shields.io/badge/Custody-Read--Only%20Zero--Key-brightgreen)](SECURITY.md)

---

## Live Ethereum Mainnet Forensic Findings (Block `26,633,893` — December 15, 2026)

Using **zero API keys**, **zero private keys**, and **zero shell subprocesses**, `v0.2.0` reconciles block-pinned Ethereum Mainnet storage (`LidoLocator`, `VaultHub`, `OperatorGrid`, `LazyOracle`, `IStakingVault`, `Lido`, `WithdrawalQueueERC721`, `DualGovernance`, `Chainlink ETH/USD`), **14 daily `prevTreeCID` IPFS Merkle trees (`14/14` CIDv0 UnixFS SHA-256 content hashes + `336/336` verified OpenZeppelin `StandardMerkleTree` proofs)**, and live `eth_call` swap quotes across `Fluid DEX`, `Curve`, and `Uniswap V3`:

| Forensic Dimension | Live Mainnet Measurement (`Block 26,633,893`) | Operational Relevance for Lido V3 & DAO Treasury |
| --- | --- | --- |
| **1. Fee-Triggered Beacon Deposit Auto-Pause & `$3,979` Collectable Treasury Fees** | **`2` Mainnet `stVaults`** have `beaconChainDepositsPaused() == true`: `0x54bA...B506` is voluntary (`pauseIntent == true`), whereas top debt vault **`0xd402...F711` (`5,445.73 stETH`, `96.41%` of `stVaults` debt) is involuntary (`pauseIntent == false`)** due to **`2.145 ETH` (`>= 1 ETH` `MIN_BEACON_DEPOSIT`) unsettled Lido fees**. Across the fleet, **`2.898 ETH` (`$3,978.54`)** in Lido Treasury fees (`2.689 ETH` on `0xd402...F711` backed by `10.45 ETH` idle `availableBalance`) is immediately permissionlessly settleable once stale `LazyOracle` proofs (`21/24` = `87.5%` stale) are applied. | `VaultHub.settleLidoFees(vault)` is permissionless, **but reverts when `!isReportFresh(vault)`**. `tool_prepare_lazy_oracle_proof_tx` generates an **atomic 2-tx unsigned Safe batch (`LazyOracle.updateVaultData` + `VaultHub.settleLidoFees`)** to flush `$3,978.54` straight to Lido Treasury and unblock `0xd402...F711` deposits. |
| **2. 14-Day Verified `prevTreeCID` IPFS Merkle History (`336/336` Leaves)** | Walking `14` daily `LazyOracle` IPFS reports (`2026-12-01` `QmSDPntZ...` -> `2026-12-14` `QmRGRw1b...`, **`336/336` double-`keccak256` Merkle proofs verified**) shows `stVaults` accrued **`+0.5371 ETH` fees over `13.0d`** (**`15.08 ETH/yr` / `$20,704/yr`** run-rate) and experienced a **`-1,018.82 ETH` single-day withdrawal** on `2026-12-14` (`18,259.01 -> 17,240.19 ETH`). | Reconstructs trustless multi-week `stVaults` TVL, share minting (`+30.13` shares), and fee accrual time-series directly from content-addressed IPFS Merkle trees with zero centralized indexer dependency. |
| **3. Thin Rebalance Buffers (`25 bps` Tier Gap) & Unsynced Tiers** | **`5,648.35 stETH`** (`$7.76M`) minted across `24` vaults (`17,052.17 ETH` on-chain TVL, `43` operators, `205` tiers; `HHI = 9,300.3`). Nominal gap (`reserveRatioBP - forcedRebalanceThresholdBP`) is **`25 bps`** (`5.00%` vs `4.75%`); a **`-2.40%` (`-140.46 ETH`)** CL drawdown on `0xd402...F711` triggers forced rebalance, and `1` vault (`0x3eda...d9c4`) has unsynced `VaultConnection` vs `OperatorGrid` tier ratios. | Exact `VaultHub._isThresholdBreached` & `_healthShortfallShares` parity, separating `vault_funded_force_rebalance_eth` from `protocol_bad_debt_eth` under `-0.5%` to `-10.0%` CL slashing stress. |
| **4. `308,022 stETH` Queue vs. Live `712 stETH` `Fluid` Band Contraction** | `WithdrawalQueueERC721` holds **`308,021.63 stETH` (`$422.91M`, `860` requests)** unfinalized vs. **`2,100.07 ETH`** `bufferedEther` (**`146.7x`**). Multi-stage parallel probing pins `Fluid DEX wstETH/ETH`'s live single-swap `DexT1` band cap shrinking intraday from `1,560 -> 712 stETH` (`<= 10 stETH` resolution). Optimal multi-DEX exit auto-caps Fluid at **`712 stETH` (`71.2%`)** + `Curve Legacy` (`18.8%`) + `UniV3 1bp` (`10.0%`) at **`8.60 bps`** for `1,000 stETH` (`26.92 bps` at `10,000 stETH`, `3,463.92 bps` at `25,000 stETH`). | Without dynamic `DexT1` band probing, even a `1,000 stETH` single-venue swap through `Fluid DEX` (`~$48.4M` nominal TVL) **reverts on-chain** once Fluid's per-block withdrawal band contracts below `1,000 stETH`. Compares optimal 5-pool split cost against `1:1` `WithdrawalQueue` wait APR cost (`5.31 bps` @ `6.8d`). |

---

## Visual Evidence (Generated Directly from Block-Pinned `data/live_snapshot.json`)

### 1. Lido V3 `stVaults` — Forced-Rebalance Buffers, Deposit Pauses & Fee Obligations
![stVaults Forced-Rebalance Buffers](assets/01_stvaults_staleness_and_reserve_buffers.svg)

### 2. 14-Day Cryptographically Verified `LazyOracle` IPFS Merkle History (`336/336` Proofs)
![14-Day Verified IPFS Merkle History](assets/04_stvaults_14d_verified_ipfs_history.svg)

### 3. Core `stETH` Unfinalized `WithdrawalQueue` Backlog vs. Instant On-Chain ETH Buffers
![WithdrawalQueue vs DEX Liquidity](assets/02_withdrawal_queue_vs_dex_liquidity.svg)

### 4. Multi-DEX Optimal Split Exit Cost vs. `1:1` `WithdrawalQueue` Opportunity Cost
![Multi-DEX Slippage Curve](assets/03_multi_dex_exit_slippage_curve.svg)

---

## Quick Start (Reproduce in 30 Seconds)

```bash
git clone https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp.git
cd lido-stvaults-risk-mcp
uv venv --python 3.11
uv pip install -e ".[dev]"

# 1. Run all 12 zero-mock tests (Keccak-256, CIDv0 SHA-256 + 336 Merkle proofs, Safe batch, 6/6 MCP stdio E2E & AST security)
.venv/bin/pytest -v

# 2. Fetch fresh block-pinned Mainnet + 14d IPFS snapshot, regenerate 4 SVGs & docs/feed.json
.venv/bin/lido-stvaults-risk-mcp --refresh --charts --feed

# 3. Emit live-simulated unsigned Safe TX Builder v1.0 batch (updateVaultData + settleLidoFees)
.venv/bin/lido-stvaults-risk-mcp --prepare-proof 0xd402937b3Ff3c187f727C1146a9E846275E9F711
```

---

## Connect as an MCP Server (Claude Code / Codex / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "lido-stvaults-risk": {
      "command": "/path/to/lido-stvaults-risk-mcp/.venv/bin/lido-stvaults-risk-mcp"
    }
  }
}
```

### Exposed Read-Only MCP Tools (6 Tools, Zero Private Keys, Stdio E2E Verified)

| Tool | Provenance Layer | Description |
| --- | --- | --- |
| `tool_audit_stvaults_fleet` | `OBSERVED_ONCHAIN_PLUS_IPFS_MERKLE_VERIFIED` | Block-pinned scan of all Mainnet `stVaults`, `VaultRecord`, `obligations()`, `beaconChainDepositsPaused()`, `availableBalance()`, and `24/24` double-`keccak256` IPFS Merkle proofs + post-refresh permissionlessly settleable Lido Treasury fees. |
| `tool_audit_stvaults_history` | `VERIFIED_IPFS_MERKLE_HISTORY_CHAIN` | Walks `LazyOracle`'s `prevTreeCID` chain across `14` daily IPFS reports, verifying all `336/336` historical Merkle proofs to measure TVL inflows/outflows, share minting, and annualized Lido fee velocity. |
| `tool_audit_vault_rebalance_and_tier_risk` | `OBSERVED_ONCHAIN_FACT` | Exact `VaultHub` Forced-Rebalance ETH/percentage drawdown buffers, `stETH` debt HHI concentration, and `VaultConnection` vs. `OperatorGrid` tier parameter sync checks. |
| `tool_prepare_lazy_oracle_proof_tx` | `UNSIGNED_CALLDATA_LIVE_SIMULATED` | Verifies a stale `stVault`'s IPFS Merkle proof locally, simulates `LazyOracle.updateVaultData` via `eth_call`, and emits an **unsigned Safe TX Builder v1.0 batch (`updateVaultData` + optional `VaultHub.settleLidoFees`)** and `cast send --ledger` template. |
| `tool_route_steth_exit_vs_queue` | `OBSERVED_ONCHAIN_QUOTES_PLUS_CONVEX_ROUTING` | Binary-probes `Fluid DEX`'s exact live `DexT1` single-swap cap, solves upper-concave-envelope split routing across `Fluid DEX`, `Curve Legacy`, `Curve NG`, and `Uniswap V3` (1bp & 5bp), and compares against `WithdrawalQueue` 1:1 wait-time APR opportunity cost. |
| `tool_audit_dual_governance_and_stress` | `OBSERVED_ONCHAIN_PLUS_DETERMINISTIC_STRESS` | Dynamically resolves `DualGovernance.getVetoSignallingEscrow()` & `LidoLocator`, computes exact `Escrow.sol` distance to `1.0%` First Seal / `10.0%` Second Seal, and runs a deterministic CL slashing stress grid (`-0.5%` to `-10.0%`). |

---

## Security, Custody & Methodology Boundaries

- **Zero Custody & Zero Subprocesses**: `src/` contains **zero** wallet/key/signing APIs, **zero** `subprocess` shell calls, and **zero** telemetry. Enforced via AST inspection and real MCP stdio wire-protocol E2E testing in [`tests/test_live_mainnet_and_security.py`](tests/test_live_mainnet_and_security.py) and documented in [`SECURITY.md`](SECURITY.md).
- **Hardened HTTPS & IPFS Verification**: Custom redirect handler blocks `http://` downgrades and private/loopback/link-local IPs; enforces strict CID regex validation, a `10 MiB` payload ceiling, and bit-for-bit `tree[0] == LazyOracle.latestReportData().treeRoot` + double-`keccak256` leaf verification across every current and historical frame.
- **Explicit Scope Caveats**: Does not claim off-chain identity attribution for vault owners, does not cover CSM solo-operator bond/strike accounting or `Lido Lend` markets, and models multi-DEX routing strictly over observed block-pinned `eth_call` quote points (`<= 25,000 stETH`).
