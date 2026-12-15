# Lido V3 `stVaults`, `LazyOracle` Merkle Verifier & `stETH` Exit-Liquidity Risk MCP (`lido-stvaults-risk-mcp`)

> **100% read-only, zero-custody MCP server, CLI, and live cryptographic audit feed for Lido V3 `stVaults` (`VaultHub`, `OperatorGrid`, `LazyOracle` IPFS Merkle proofs), `stETH` `WithdrawalQueueERC721` vs. multi-DEX optimal exit routing (`Fluid DEX` + `Curve` + `Uniswap V3`), and `DualGovernance` rage-quit risk on Ethereum Mainnet.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Custody: Zero-Key Read-Only](https://img.shields.io/badge/Custody-Read--Only%20Zero--Key-brightgreen)](SECURITY.md)

---

## Live Ethereum Mainnet Forensic Findings (Block `26,633,399` — December 15, 2026)

Using **zero API keys**, **zero private keys**, and **zero shell subprocesses**, this repository reconciles raw Ethereum Mainnet storage (`VaultHub`, `OperatorGrid`, `LazyOracle`, `Lido`, `WithdrawalQueueERC721`, `DualGovernance`, `Chainlink ETH/USD`), OpenZeppelin `StandardMerkleTree` v1 IPFS proofs (`QmRGRw1bAgEn2phgHieGLbnVy3exauMYrKdoauP8LNXH6f`), and live `eth_call` swap quotes across `Fluid DEX`, `Curve`, and `Uniswap V3`:

| Forensic Dimension | Live Mainnet Measurement (`Block 26,633,399`) | Why It Matters for Lido V3 Integrators & Risk Teams |
| --- | --- | --- |
| **1. `LazyOracle` On-Chain Staleness Across `stVaults`** | **`21 / 24` (`87.5%`)** connected Mainnet `stVaults` have `VaultHub.isReportFresh(vault) == false` — including **`100%` (`5,648.35 / 5,648.35 stETH`)** of all `stETH`-minting vaults. Top debt vault `0xd402...F711` (`5,445.73 stETH`) is **`19.0 days` stale** on-chain (`+7.72 ETH` unapplied CL value, `5.47 ETH` cumulative Lido fees). | `LazyOracle` posts only the global IPFS `treeRoot` (`0x43c1...a16a`). Until `updateVaultData` is submitted with a valid Merkle proof (`24/24` verified locally & via `eth_call`), mints/withdrawals/fee settlements revert or read stale values. |
| **2. `stVaults` Debt Concentration & Rebalance Buffers** | **`5,648.35 stETH`** (`$7.77M`) minted across `24` vaults (`17,052.17 ETH` / `$23.47M` TVL, `43` `OperatorGrid` operators, `205` tiers). Single vault `0xd402...F711` holds **`96.41%`** of all `stVaults` debt (`HHI = 9,300.3`) with `7.03%` equity reserve vs. `4.75%` `forcedRebalanceThresholdBP`. | Nominal tier gap (`reserveRatioBP - forcedRebalanceThresholdBP`) is just **`25 bps`** (`5.00%` vs `4.75%`). A **`-2.40%` (`-140.46 ETH`)** CL balance drawdown on `0xd402...F711` triggers mandatory `VaultHub` forced rebalance (`399.58 ETH` at `-2.5%` fleet shock). |
| **3. `307,995 stETH` Queue Backlog vs. `Fluid` Band Cliff** | `WithdrawalQueueERC721` holds **`307,994.64 stETH` (`$423.87M`, `856` requests)** unfinalized vs. **`2,069.76 ETH`** `bufferedEther` (**`148.8x`**). Optimal multi-DEX exit costs **`8.44 bps`** at `1,000 stETH` and **`26.39 bps`** at `10,000 stETH`, but spikes to **`3,354.88 bps` (`33.55%`)** at `25,000 stETH`. | Although `Fluid DEX wstETH/ETH` reports `~$48.4M` TVL, its on-chain `DexT1` limit reverts atomic `wstETH -> ETH` swaps `>= 5,000 stETH`, pushing oversized liquidations onto `Curve` + `UniV3` (`17,129.2 ETH` total spot ETH). At `1,000 stETH`, `1:1` queue wait (`~6.8d` = `5.31 bps` APR cost) beats instant DEX (`8.44 bps`). |
| **4. `LazyOracle` Quarantine & Dual Governance** | Vault `0x5E25...7EEd` holds **`32.01 ETH`** in active `72h` `LazyOracle` quarantine (`258.0d` stale on-chain). `DualGovernance` (`0xC1db...486E`) is in **`Normal`** state, **`96,424.11 stETH` (`$132.70M`)** below the `1.0%` First Seal timelock trigger. | Monitors both `LazyOracle` deposit/reward quarantine holds and `VetoSignalingEscrow` proximity to governance rage-quit timelocks in one machine-readable JSON feed. |

---

## Visual Evidence (Generated Directly from `data/live_snapshot.json`)

### 1. Lido V3 `stVaults` — Forced-Rebalance Buffers & `LazyOracle` On-Chain Staleness
![stVaults Forced-Rebalance Buffers](assets/01_stvaults_staleness_and_reserve_buffers.svg)

### 2. Core `stETH` Unfinalized `WithdrawalQueue` Backlog vs. Instant On-Chain ETH Buffers
![WithdrawalQueue vs DEX Liquidity](assets/02_withdrawal_queue_vs_dex_liquidity.svg)

### 3. Multi-DEX Optimal Split Exit Cost vs. `1:1` `WithdrawalQueue` Opportunity Cost
![Multi-DEX Slippage Curve](assets/03_multi_dex_exit_slippage_curve.svg)

---

## Quick Start (Reproduce in 30 Seconds)

```bash
git clone https://github.com/wuhuplus-svg/lido-stvaults-risk-mcp.git
cd lido-stvaults-risk-mcp
uv venv --python 3.11
uv pip install -e ".[dev]"

# 1. Run zero-mock unit, cryptographic Merkle proof, math invariant & AST zero-custody tests
.venv/bin/pytest -v

# 2. Fetch fresh live Ethereum Mainnet + LazyOracle IPFS snapshot, regenerate SVGs & docs/feed.json
.venv/bin/lido-stvaults-risk-mcp --refresh --charts --feed

# 3. Generate live-simulated unsigned LazyOracle.updateVaultData calldata & Safe TX Builder JSON for a stale stVault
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

### Exposed Read-Only MCP Tools (5 Tools, Zero Private Keys)

| Tool | Provenance Layer | Description |
| --- | --- | --- |
| `tool_audit_stvaults_fleet` | `OBSERVED_ONCHAIN_PLUS_IPFS_MERKLE_VERIFIED` | Scans all Mainnet `stVaults` (`VaultHub`, `OperatorGrid`, `LazyOracle`), verifies all `24/24` OpenZeppelin double-`keccak256` IPFS Merkle proofs against on-chain `treeRoot`, and quantifies report staleness, unapplied CL drift, fees, and active `72h` quarantines. |
| `tool_audit_vault_rebalance_and_tier_risk` | `OBSERVED_ONCHAIN_FACT` | Computes exact per-vault `VaultHub` Forced-Rebalance ETH/percentage drawdown buffers (`effectiveReserveBP` vs. `forcedRebalanceThresholdBP`), `OperatorGrid` tier utilization, and `stETH` debt HHI concentration. |
| `tool_prepare_lazy_oracle_proof_tx` | `UNSIGNED_CALLDATA_LIVE_SIMULATED` | Verifies a stale `stVault`'s IPFS Merkle proof locally, simulates `LazyOracle.updateVaultData(...)` via Mainnet `eth_call`, and emits **unsigned calldata + Safe Transaction Builder v1.0 JSON + `cast send --ledger` template**. |
| `tool_route_steth_exit_vs_queue` | `OBSERVED_ONCHAIN_QUOTES_PLUS_CONVEX_ROUTING` | Queries live `eth_call` quotes across `Fluid DEX` (`DexReservesResolver`), `Curve Legacy`, `Curve NG`, and `Uniswap V3` (`QuoterV2` 1bp & 5bp), solves marginal-rate convex split routing (`100`–`25,000 stETH`), and compares against `WithdrawalQueue` 1:1 wait-time APR opportunity cost. |
| `tool_audit_dual_governance_and_stress` | `OBSERVED_ONCHAIN_PLUS_DETERMINISTIC_STRESS` | Reads `DualGovernance` & `VetoSignalingEscrow` distance to `1.0%` First Seal / `10.0%` Second Seal, and runs a deterministic CL slashing stress grid (`-0.5%` to `-10.0%`) across all `stVaults`. |

---

## Security, Custody & Methodology Boundaries

- **Zero Custody & Zero Subprocesses**: `src/` contains **zero** wallet/key/signing APIs, **zero** `subprocess` shell calls, and **zero** telemetry. Enforced via AST inspection in [`tests/test_live_mainnet_and_security.py`](tests/test_live_mainnet_and_security.py) and documented in [`SECURITY.md`](SECURITY.md).
- **Hardened IPFS Verification**: Enforces `https://` gateways, strict CID regex validation, a `10 MiB` payload ceiling, and bit-for-bit `tree[0] == LazyOracle.latestReportData().treeRoot` + double-`keccak256` leaf verification.
- **Explicit Scope Caveats**: Does not claim off-chain identity attribution for vault owners, does not cover CSM solo-operator bond/strike accounting (covered by separate CSM tooling) or `Lido Lend` markets, and models multi-DEX routing strictly over observed on-chain `eth_call` quote points (`<= 25,000 stETH`).
